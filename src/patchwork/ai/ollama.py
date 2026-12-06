"""Fournisseur Ollama local, limité au loopback.

Ce module est le **seul** de ``patchwork.ai`` autorisé à utiliser le réseau, et il ne peut joindre
qu'une adresse de bouclage littérale (``127.0.0.0/8`` ou ``::1``), en HTTP, sur ``POST /api/chat``.

Garde-fous :

- l'URL de base est validée avant tout appel : schéma ``http`` seulement, adresse IP littérale de
  bouclage (ou ``localhost``, transformé en ``127.0.0.1`` **sans résolution**), aucun identifiant,
  chemin, paramètre ni fragment. Tout autre nom d'hôte est refusé : aucune résolution DNS n'a donc
  jamais lieu ;
- le transport vérifie encore chaque requête (schéma, adresse, port, méthode, chemin) avant de
  l'envoyer ; l'URL de la requête est construite ici, jamais fournie par un appelant ou un serveur ;
- aucune redirection n'est suivie (une réponse 3xx est une erreur, son ``Location`` n'est pas
  lu), les variables d'environnement de proxy sont ignorées, HTTP/2 et la compression sont
  désactivés ;
- le corps de la réponse est lu par morceaux et plafonné ; le délai est borné par phase et au
  total ;
- la réponse n'est qu'une donnée non fiable : ses erreurs sont remplacées par des messages fixes, et
  le texte renvoyé doit encore passer ``validate_output`` avant tout usage.

Rien n'est téléchargé : ce module ne fait jamais ``pull`` et n'appelle aucun autre point d'entrée.
"""

import asyncio
import ipaddress
import json
import math
import re
from typing import Any

import httpx

from patchwork.ai.provider import ProviderKind
from patchwork.ai.types import Prompt, ProviderConfigError, ProviderError

DEFAULT_BASE_URL = "http://127.0.0.1:11434"
# Modèle initial (docs/ai.md, section 5) : tag officiel de la bibliothèque Ollama (Apache 2.0).
DEFAULT_MODEL = "qwen3.5:4b-q4_K_M"
CHAT_PATH = "/api/chat"
MAX_NUM_PREDICT = 2_048
# Une sortie de N octets peut arriver échappée en JSON (jusqu'à 6 octets par octet) dans une
# enveloppe de métadonnées : au-delà, la réponse est coupée et refusée.
MAX_ESCAPE_FACTOR = 6
ENVELOPE_ALLOWANCE = 4_096

_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}", re.ASCII)
_OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "steps": {"type": "array", "items": {"type": "string"}},
        "notes": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["summary", "steps", "notes"],
    "additionalProperties": False,
}


def _loopback_origin(base_url: str) -> tuple[str, int]:
    """Adresse littérale de bouclage et port d'une URL de base, sinon ``ProviderConfigError``."""
    refusal = ProviderConfigError(
        "L'URL d'Ollama doit être http://<adresse de bouclage>[:port] "
        "(127.0.0.1, ::1 ou localhost) sans identifiant, chemin ni paramètre."
    )
    if not isinstance(base_url, str) or not base_url.isascii():
        raise refusal
    try:
        url = httpx.URL(base_url)
        host = url.host
        port = url.port if url.port is not None else 11434
        simple = (
            url.scheme == "http"
            and not url.username
            and not url.password
            and url.path in ("", "/")
            and not url.query
            and not url.fragment
        )
    except (ValueError, httpx.InvalidURL) as error:
        raise refusal from error
    if not simple or not 0 < port < 65_536:
        raise refusal
    if host.lower() == "localhost":
        return "127.0.0.1", port  # jamais résolu : adresse imposée
    try:
        address = ipaddress.ip_address(host)
    except ValueError as error:  # nom d'hôte : refusé, pour ne jamais résoudre de DNS
        raise refusal from error
    # IPv4 de bouclage ou ::1 exactement ; une adresse IPv4 mappée en IPv6 est refusée.
    if isinstance(address, ipaddress.IPv4Address) and address.is_loopback:
        return str(address), port
    if address == ipaddress.IPv6Address("::1"):
        return str(address), port
    raise refusal


class _LoopbackGuard(httpx.AsyncBaseTransport):
    """Dernier verrou : refuse toute requête qui ne vise pas exactement le point d'entrée prévu."""

    def __init__(self, inner: httpx.AsyncBaseTransport, *, host: str, port: int) -> None:
        self._inner = inner
        self._host = host
        self._port = port

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        if (
            url.scheme != "http"
            or url.host != self._host
            or url.port != self._port
            or request.method != "POST"
            or url.path != CHAT_PATH
            or url.query
            or url.fragment
        ):
            raise ProviderError("Requête refusée : le fournisseur local ne joint que le loopback.")
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def _reject_constant(_: str) -> None:
    raise ValueError("non-finite number")


class OllamaProvider:
    """Fournisseur local : parle à l'API HTTP d'Ollama sur le loopback uniquement."""

    name = "ollama"
    kind: ProviderKind = "local"

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_BASE_URL,
        model: str = DEFAULT_MODEL,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._host, self._port = _loopback_origin(base_url)
        if not isinstance(model, str) or _MODEL.fullmatch(model) is None:
            raise ProviderConfigError("Nom de modèle Ollama invalide.")
        self.model = model
        self._transport = transport  # seulement pour les tests : le garde s'applique quand même

    async def generate(
        self, prompt: Prompt, *, max_output_bytes: int, timeout_seconds: float
    ) -> str:
        if (
            isinstance(max_output_bytes, bool)
            or not isinstance(max_output_bytes, int)
            or max_output_bytes <= 0
            or isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, int | float)
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ProviderConfigError("Limites de sortie ou de délai invalides.")
        try:
            async with asyncio.timeout(timeout_seconds):
                body = await self._post(prompt, max_output_bytes, timeout_seconds)
        except TimeoutError:
            raise ProviderError("Ollama n'a pas répondu dans le délai imparti.") from None
        return self._content(body, max_output_bytes)

    def _payload(self, prompt: Prompt, max_output_bytes: int) -> bytes:
        document = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": prompt.system},
                {"role": "user", "content": prompt.user},
            ],
            "stream": False,
            "think": False,  # le raisonnement du modèle n'est ni utile ni conservé
            "format": _OUTPUT_SCHEMA,
            "options": {
                "temperature": 0,
                "seed": 0,
                "num_predict": min(max_output_bytes, MAX_NUM_PREDICT),
            },
        }
        return json.dumps(document, ensure_ascii=True).encode("ascii")

    async def _post(self, prompt: Prompt, max_output_bytes: int, timeout_seconds: float) -> bytes:
        inner = self._transport or httpx.AsyncHTTPTransport(
            trust_env=False,
            http2=False,
            retries=0,
            limits=httpx.Limits(max_connections=1, max_keepalive_connections=0),
        )
        host = f"[{self._host}]" if ":" in self._host else self._host
        url = f"http://{host}:{self._port}{CHAT_PATH}"
        cap = MAX_ESCAPE_FACTOR * max_output_bytes + ENVELOPE_ALLOWANCE
        try:
            async with httpx.AsyncClient(
                transport=_LoopbackGuard(inner, host=self._host, port=self._port),
                timeout=httpx.Timeout(timeout_seconds),
                follow_redirects=False,
                trust_env=False,
            ) as client:
                request = client.build_request(
                    "POST",
                    url,
                    content=self._payload(prompt, max_output_bytes),
                    headers={
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                        "Accept-Encoding": "identity",
                    },
                )
                response = await client.send(request, stream=True)
                try:
                    return await self._read(response, cap)
                finally:
                    await response.aclose()
        except ProviderError:
            raise
        except httpx.TimeoutException:
            raise ProviderError("Ollama n'a pas répondu dans le délai imparti.") from None
        except httpx.HTTPError:
            raise ProviderError("Ollama est injoignable sur le loopback.") from None

    @staticmethod
    async def _read(response: httpx.Response, cap: int) -> bytes:
        status = response.status_code
        if 300 <= status < 400:
            raise ProviderError("Redirection refusée : elle n'est jamais suivie.")
        if status == httpx.codes.NOT_FOUND:
            raise ProviderError("Ollama ne connaît pas ce modèle ou ce point d'entrée (404).")
        if status != httpx.codes.OK:
            raise ProviderError(f"Ollama a répondu HTTP {status}.")
        content_type = response.headers.get("content-type", "").split(";")[0].strip().lower()
        if content_type != "application/json":
            raise ProviderError("Ollama a renvoyé un type de contenu inattendu.")
        chunks: list[bytes] = []
        size = 0
        async for chunk in response.aiter_raw():
            size += len(chunk)
            if size > cap:
                raise ProviderError("La réponse d'Ollama est trop volumineuse.")
            chunks.append(chunk)
        return b"".join(chunks)

    @staticmethod
    def _content(body: bytes, max_output_bytes: int) -> str:
        invalid = ProviderError("Ollama a renvoyé une réponse invalide.")
        try:
            envelope = json.loads(
                body.decode("utf-8"),
                object_pairs_hook=_reject_duplicates,
                parse_constant=_reject_constant,
            )
        # JSON, UTF-8, clé en double, nombre non fini ou imbrication excessive (RecursionError)
        except (ValueError, RecursionError):
            raise invalid from None
        message = envelope.get("message") if isinstance(envelope, dict) else None
        if (
            not isinstance(envelope, dict)
            or envelope.get("done") is not True
            or not isinstance(message, dict)
            or message.get("role") != "assistant"
            or not isinstance(message.get("content"), str)
        ):
            raise invalid
        if envelope.get("done_reason") == "length":
            raise ProviderError("La réponse d'Ollama a été tronquée (limite de longueur).")
        text: str = message["content"]
        if len(text.encode("utf-8")) > max_output_bytes:
            raise ProviderError("La réponse d'Ollama dépasse la taille autorisée.")
        return text  # message.thinking et tout autre champ sont ignorés
