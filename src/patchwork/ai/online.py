"""Connector of the online services: the **only** module of ``patchwork.ai`` that can leave this
computer. The user must have agreed first (``adapt.py`` checks it before anything is built here).

What is added to the protections of ``exchange.py``:

- ``https`` only, and the certificate and the name of the server are always verified;
- the address of a known service is fixed. The one of another service is a domain name with a simple
  path, without credentials or parameters;
- the key only goes to the host of its service, in the ``Authorization`` header. It stays in a
  ``SecretStr``, and an answer that repeats it is refused;
- the text of an error is never read: only the status and ``Retry-After`` are;
- a wait that the service asks for is respected if it is short, once for each text, and the total
  for a scan is limited.
"""

import asyncio
import functools
import json
import math
import re
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from time import perf_counter
from typing import Any, ClassVar

import httpx
from pydantic import SecretStr

from patchwork.ai.exchange import RequestGuard, exchange, late
from patchwork.ai.openai_format import MODELS_PATH, OpenAIFormat, read_models
from patchwork.ai.programs import Service
from patchwork.ai.provider import ProviderKind
from patchwork.ai.types import Prompt, ProviderConfigError, ProviderError, ProviderProblem
from patchwork.retry_after import parse_retry_after

MAX_LIST_BYTES = 4 * 1024 * 1024
MAX_WAIT_SECONDS = 60.0  # for one text
MAX_TOTAL_WAIT_SECONDS = 300.0  # for a scan
_DAY = 86_400
BUSY = frozenset({503, 529})  # 529: Anthropic, when it has too many requests
_SHORTEST_KEY = 8  # a shorter text is in ordinary words

_HOST = re.compile(
    r"(?=.{4,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})",
    re.ASCII,
)
_PATH = re.compile(r"(?:/[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}){1,8}", re.ASCII)


@dataclass(frozen=True, slots=True)
class OnlineAddress:
    """A checked address: a domain name, a port and a path."""

    host: str
    port: int
    path: str

    def __str__(self) -> str:
        port = "" if self.port == 443 else f":{self.port}"
        return f"https://{self.host}{port}{self.path}"


def parse_online_address(text: object) -> OnlineAddress:
    """``ProviderConfigError`` if it is not a simple ``https`` address. The message is fixed."""
    refusal = ProviderConfigError(
        "The URL must be https://<domain name>[:port][/path] without credentials or parameters."
    )
    if not isinstance(text, str) or not text.isascii() or "?" in text or "#" in text:
        raise refusal
    try:
        url = httpx.URL(text)
        host = url.raw_host.decode("ascii")
        path = url.raw_path.decode("ascii").rstrip("/") or "/v1"
        port = 443 if url.port is None else url.port
    except (ValueError, httpx.InvalidURL) as error:
        raise refusal from error
    if (
        url.scheme != "https"
        or url.userinfo
        or not 0 < port < 65_536
        or _HOST.fullmatch(host) is None
        or _PATH.fullmatch(path) is None
    ):
        raise refusal
    return OnlineAddress(host, port, path)


@functools.cache
def tls_context() -> ssl.SSLContext:
    """Verifies the certificate and the name. The variables of the environment change nothing."""
    return httpx.create_ssl_context(trust_env=False)


def open_transport() -> httpx.AsyncBaseTransport:
    """The real connections. The tests replace this function: none of them can go online."""
    return httpx.AsyncHTTPTransport(
        verify=tls_context(),
        trust_env=False,
        http2=False,
        retries=0,
        limits=httpx.Limits(max_connections=1, max_keepalive_connections=0),
    )


class OnlineEndpoint:
    """One method and one path of a service, with its key. Nothing else can be requested."""

    def __init__(
        self, service: Service, address: OnlineAddress, key: SecretStr, method: str, path: str
    ) -> None:
        self._service = service
        self._address = OnlineAddress(address.host, address.port, address.path + path)
        self._key = key
        self._method = method

    async def send(self, content: bytes | None, *, cap: int, timeout_seconds: float) -> bytes:
        address, label = self._address, self._service.label
        guard = RequestGuard(
            open_transport(),
            scheme="https",
            host=address.host,
            port=address.port,
            path=address.path,
            method=self._method,
            refusal=f"Request refused: it is not one of the two that go to {label}.",
        )
        return await exchange(
            guard,
            method=self._method,
            url=str(address),
            content=content,
            headers={
                **dict(self._service.headers),
                "Authorization": f"Bearer {self._key.get_secret_value()}",
            },
            cap=cap,
            timeout_seconds=timeout_seconds,
            label=label,
            unreachable=f"{label} is unreachable at {address.host}.",
            refusal=self._refusal,
        )

    def _refusal(self, response: httpx.Response) -> ProviderError | None:
        """The meaning of a status. The body is never read: it can repeat a part of the key."""
        status, label = response.status_code, self._service.label
        if status == 401:
            return ProviderError(
                f"{label} refused the key (401).",
                problem=ProviderProblem.KEY,
                status=status,
                final=True,
            )
        if status == 402:
            return ProviderError(
                f"{label} says that your account has no credit left (402).",
                status=status,
                final=True,
            )
        if status == 403:
            return ProviderError(
                f"{label} does not accept this account or this country (403).",
                status=status,
                final=True,
            )
        if status == 404:
            message = f"{label} does not know this model (404)."
            if self._service.privacy_page:
                message += (
                    " The privacy settings of your account can also exclude it: "
                    f"{self._service.privacy_page}"
                )
            return ProviderError(message, status=status)
        if status != 429 and status not in BUSY:
            return None
        delay = parse_retry_after(response.headers.get("retry-after"))
        if delay is not None:
            return ProviderError(
                f"{label} asks to wait for {duration(delay)} ({status}).",
                status=status,
                retry_after=delay,
                final=delay > MAX_WAIT_SECONDS,
            )
        if status in BUSY:
            return ProviderError(f"{label} is not available now ({status}).", status=status)
        return ProviderError(
            f"{label} says that a limit is reached, or that your account has no credit left (429).",
            status=status,
            final=True,
        )


def duration(seconds: float) -> str:
    if seconds > _DAY:  # also a number that is too large to be written
        return "more than a day"
    return f"{math.ceil(seconds)} second(s)"


class OnlineProvider(OpenAIFormat):
    """Remote provider: one service, with the key of the user.

    ``on_wait`` receives a message before each wait. Without it, there is no wait.
    """

    kind: ProviderKind = "remote"
    optional_fields: ClassVar[frozenset[str]] = frozenset({"reasoning_effort", "temperature"})

    def __init__(
        self,
        service: Service,
        *,
        address: OnlineAddress,
        key: SecretStr,
        model: str,
        on_wait: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__(
            name=service.name,
            label=service.label,
            model=model,
            chat=OnlineEndpoint(service, address, key, "POST", service.chat_path),
        )
        self._service = service
        self._key = key
        self._on_wait = on_wait
        self._waited = 0.0

    async def generate(
        self, prompt: Prompt, *, max_output_bytes: int, timeout_seconds: float
    ) -> str:
        start = perf_counter()
        try:
            return await super().generate(
                prompt, max_output_bytes=max_output_bytes, timeout_seconds=timeout_seconds
            )
        except ProviderError as error:
            if error.retry_after is None or error.final or self._on_wait is None:
                raise
            delay = error.retry_after
            if self._waited + delay > MAX_TOTAL_WAIT_SECONDS:
                raise ProviderError(
                    f"{self.label} asks to wait again: the limit of "
                    f"{MAX_TOTAL_WAIT_SECONDS / 60:g} minutes for a scan is reached.",
                    status=error.status,
                    final=True,
                ) from None
        remaining = timeout_seconds - (perf_counter() - start)  # the wait does not count
        if remaining <= 0:
            raise late(self.label)
        self._waited += delay
        self._on_wait(f"{self.label} asks to wait: next try in {duration(delay)}.")
        await asyncio.sleep(delay)
        return await super().generate(
            prompt, max_output_bytes=max_output_bytes, timeout_seconds=remaining
        )

    def _own_fields(self, max_tokens: int) -> dict[str, object]:
        fields: dict[str, object] = {
            self._service.length_field: max_tokens,
            "reasoning_effort": self._service.reasoning_effort,
        }
        if self._service.refuses_storage:
            fields["store"] = False  # otherwise a setting of the account can keep the texts
        return fields

    def _text(self, envelope: dict[str, Any]) -> str:
        text = self._answer(envelope)
        if _repeats(text, self._key.get_secret_value()):
            raise ProviderError(f"{self.label} repeated the key in its answer: it is not used.")
        return text

    def _answer(self, envelope: dict[str, Any]) -> str:
        """The text of the model, or ``ProviderError``. ``_text`` then looks for the key in it."""
        choices = envelope.get("choices")
        choice = choices[0] if isinstance(choices, list) and choices else None
        reason = choice.get("finish_reason") if isinstance(choice, dict) else None
        if envelope.get("error") or (isinstance(choice, dict) and choice.get("error")):
            raise ProviderError(f"{self.label} answered with an error.")
        # Compared one by one: a list or an object cannot be searched in a set.
        if reason is not None and reason != "stop" and reason != "length":
            raise ProviderError(f"{self.label} stopped before the end of its answer.")
        return super()._text(envelope)


def _repeats(text: str, key: str) -> bool:
    """Says whether the key is in the text, even with some of its characters escaped in the JSON."""
    if len(key) < _SHORTEST_KEY:
        return False
    try:
        plain = json.dumps(json.loads(text), ensure_ascii=False)
    except (ValueError, RecursionError):  # validate_output refuses it
        plain = ""
    return key in text or json.dumps(key)[1:-1] in plain


async def list_online_models(
    service: Service, address: OnlineAddress, key: SecretStr, *, timeout_seconds: float
) -> tuple[str, ...]:
    """The names of the models of a service, without any that holds the key."""
    names = await read_models(
        OnlineEndpoint(service, address, key, "GET", MODELS_PATH),
        label=service.label,
        cap=MAX_LIST_BYTES,
        timeout_seconds=timeout_seconds,
    )
    secret = key.get_secret_value()
    return tuple(name for name in names if len(secret) < _SHORTEST_KEY or secret not in name)
