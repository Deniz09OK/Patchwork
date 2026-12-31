"""What every connector shares, local or online: how to send a request and read an answer.

This module opens no connection itself: ``loopback.py`` and ``online.py`` give it a transport.

- ``RequestGuard`` checks each request again (scheme, host, port, method, path) before it leaves;
- no redirect is followed (its ``Location`` is not read), the proxy variables are ignored;
- the body is read in pieces up to a limit; the time is limited for each phase and in total;
- an answer is only untrusted data: its errors become fixed messages, and the text of the model must
  still pass ``validate_output`` before any use.
"""

import asyncio
import json
import math
import re
from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import Any, Protocol

import httpx

from patchwork.ai.provider import ProviderKind
from patchwork.ai.types import Prompt, ProviderConfigError, ProviderError, ProviderProblem

MAX_OUTPUT_TOKENS = 2_048
# A text of N bytes can be escaped in the JSON (up to 6 bytes for one), in an envelope of metadata:
# a longer answer is cut and refused.
MAX_ESCAPE_FACTOR = 6
ENVELOPE_ALLOWANCE = 4_096

# "@" and "~": the names of LM Studio, Cloudflare and OpenRouter have them, even at the start.
_MODEL = re.compile(r"[A-Za-z0-9@~][A-Za-z0-9._:/@~-]{0,99}", re.ASCII)
_SEPARATORS = re.compile(r"[@~]")
# The usual forms of a key, for the whole text or for what "@" or "~" separates: no real name of a
# model has one of them.
_KEY = re.compile(
    r"(?i)(?:gsk_|sk-|hf_|xai-|AIza|eyJ).*"
    r"|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
    r"|[A-Za-z0-9]{32,}"
)
CUT_ADVICE = "This model thinks for too long: choose another one."
_DEFAULT_PORTS = {"http": 80, "https": 443}

# The only format that is asked of a model, whatever the program.
OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {"summary": {"type": "string"}},
    "required": ["summary"],
    "additionalProperties": False,
}


def looks_like_key(text: object) -> bool:
    """Says whether a text has the form of a key: it must then never be displayed."""
    return isinstance(text, str) and any(
        _KEY.fullmatch(part) is not None for part in (text, *_SEPARATORS.split(text))
    )


def is_model_name(name: object) -> bool:
    """Says whether a name has the format of a model, as the report accepts it, and is not a key."""
    return isinstance(name, str) and _MODEL.fullmatch(name) is not None and not looks_like_key(name)


class RequestGuard(httpx.AsyncBaseTransport):
    """Last lock: refuses any request that is not exactly the expected one."""

    def __init__(
        self,
        inner: httpx.AsyncBaseTransport,
        *,
        scheme: str,
        host: str,
        port: int,
        path: str,
        method: str,
        refusal: str,
    ) -> None:
        self._inner = inner
        self._expected = (scheme, host, port, path, method)
        self._refusal = refusal

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        port = url.port or _DEFAULT_PORTS.get(url.scheme)
        host = url.raw_host.decode("ascii")
        found = (url.scheme, host, port, url.path, request.method)
        if found != self._expected or url.query or url.fragment:
            raise ProviderError(self._refusal)
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


class Endpoint(Protocol):
    """One method and one path of a server. Nothing else can be requested with it."""

    async def send(self, content: bytes | None, *, cap: int, timeout_seconds: float) -> bytes: ...


async def exchange(
    guard: RequestGuard,
    *,
    method: str,
    url: str,
    content: bytes | None,
    cap: int,
    timeout_seconds: float,
    label: str,
    unreachable: str,
    refusal: Callable[[httpx.Response], ProviderError | None],
    headers: dict[str, str] | None = None,
) -> bytes:
    """The JSON body of the answer, of at most ``cap`` bytes, or ``ProviderError``.

    ``refusal`` gives the meaning of a status, from the status and the headers only.
    """
    sent = {"Accept": "application/json", "Accept-Encoding": "identity", **(headers or {})}
    if content is not None:
        sent["Content-Type"] = "application/json"
    try:
        async with (
            asyncio.timeout(timeout_seconds),
            httpx.AsyncClient(
                transport=guard,
                timeout=httpx.Timeout(timeout_seconds),
                follow_redirects=False,
                trust_env=False,
            ) as client,
        ):
            request = client.build_request(method, url, content=content, headers=sent)
            response = await client.send(request, stream=True)
            try:
                if 300 <= response.status_code < 400:
                    raise ProviderError("Redirect refused: it is never followed.")
                if response.status_code != httpx.codes.OK:
                    status = response.status_code
                    raise refusal(response) or ProviderError(
                        f"{label} answered HTTP {status}.", status=status
                    )
                return await _read(response, cap, label)
            finally:
                await response.aclose()
    except (TimeoutError, httpx.TimeoutException):
        raise late(label) from None
    except httpx.HTTPError:
        raise ProviderError(unreachable, problem=ProviderProblem.UNREACHABLE) from None


async def _read(response: httpx.Response, cap: int, label: str) -> bytes:
    content_type = response.headers.get("content-type", "").split(";")[0].strip().lower()
    if content_type != "application/json":
        raise ProviderError(f"{label} returned an unexpected content type.")
    chunks: list[bytes] = []
    size = 0
    async for chunk in response.aiter_raw():
        size += len(chunk)
        if size > cap:
            raise ProviderError(f"The {label} response is too large.")
        chunks.append(chunk)
    return b"".join(chunks)


def late(label: str) -> ProviderError:
    return ProviderError(
        f"{label} did not answer within the time limit.", problem=ProviderProblem.LATE
    )


def invalid_response(label: str) -> ProviderError:
    return ProviderError(f"{label} returned an invalid response.")


def read_object(body: bytes, label: str) -> dict[str, Any]:
    """The JSON object of an answer, strictly read, or ``ProviderError``."""
    try:
        document = json.loads(
            body.decode("utf-8"),
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
        )
    # JSON, UTF-8, key written twice, number that is not finite, or too many levels
    except (ValueError, RecursionError):
        raise invalid_response(label) from None
    if not isinstance(document, dict):
        raise invalid_response(label)
    return document


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def _reject_constant(_: str) -> None:
    raise ValueError("non-finite number")


class ChatProvider(ABC):
    """Base of the connectors: each one only writes the body and finds the text of the answer."""

    kind: ProviderKind = "local"
    max_output_tokens = MAX_OUTPUT_TOKENS

    def __init__(self, *, name: str, label: str, model: str, chat: Endpoint) -> None:
        if not is_model_name(model):
            raise ProviderConfigError(f"Invalid {label} model name.")
        self.name = name
        self.label = label
        self.model = model
        self._chat = chat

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
            raise ProviderConfigError("Invalid output or timeout limits.")
        document = self._document(prompt, min(max_output_bytes, self.max_output_tokens))
        cap = MAX_ESCAPE_FACTOR * max_output_bytes + ENVELOPE_ALLOWANCE
        try:
            async with asyncio.timeout(timeout_seconds):  # in total, whatever the connector sends
                body = await self._ask(document, cap=cap, timeout_seconds=timeout_seconds)
        except TimeoutError:
            raise late(self.label) from None
        text = self._text(read_object(body, self.label))
        try:
            size = len(text.encode("utf-8"))
        except UnicodeEncodeError:  # one half of a character, escaped in the JSON
            raise invalid_response(self.label) from None
        if size > max_output_bytes:
            raise ProviderError(f"The {self.label} response exceeds the allowed size.")
        return text

    async def _ask(self, document: dict[str, object], *, cap: int, timeout_seconds: float) -> bytes:
        content = json.dumps(document, ensure_ascii=True).encode("ascii")
        return await self._chat.send(content, cap=cap, timeout_seconds=timeout_seconds)

    def _truncated(self) -> ProviderError:
        return ProviderError(
            f"The {self.label} response was truncated (length limit).", problem=ProviderProblem.CUT
        )

    @abstractmethod
    def _document(self, prompt: Prompt, max_tokens: int) -> dict[str, object]:
        """The body of the request."""

    @abstractmethod
    def _text(self, envelope: dict[str, Any]) -> str:
        """The text of the model in the answer, or ``ProviderError``."""


def chat_messages(prompt: Prompt) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": prompt.system},
        {"role": "user", "content": prompt.user},
    ]
