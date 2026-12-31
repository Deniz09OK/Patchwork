"""What the connectors of the local AIs share: the **only** module of ``patchwork.ai`` that uses the
network, and only towards a literal loopback address (``127.0.0.0/8`` or ``::1``), in HTTP.

Protections, the same for every program:

- the address is checked before any call: ``http`` only, a literal loopback IP address (or
  ``localhost``, replaced with ``127.0.0.1`` **without a resolution**), no credentials, parameters
  or fragment, and at most a simple path. Any other host name is refused: no DNS query is ever made;
- a ``LoopbackEndpoint`` can only send one method to one path, and its transport checks each request
  again (scheme, address, port, method, path) before it leaves;
- no redirect is followed (its ``Location`` is not read), the proxy variables are ignored, HTTP/2
  and compression are off;
- the body is read in pieces up to a limit; the time is limited for each phase and in total;
- an answer is only untrusted data: its errors become fixed messages, and the text of the model must
  still pass ``validate_output`` before any use;
- a model that Ollama runs on its own servers is refused.
"""

import asyncio
import ipaddress
import json
import math
import re
import ssl
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

import httpx

from patchwork.ai.programs import Program
from patchwork.ai.provider import ProviderKind
from patchwork.ai.types import Prompt, ProviderConfigError, ProviderError, ProviderProblem

MAX_OUTPUT_TOKENS = 2_048
# A text of N bytes can be escaped in the JSON (up to 6 bytes for one), in an envelope of metadata:
# a longer answer is cut and refused.
MAX_ESCAPE_FACTOR = 6
ENVELOPE_ALLOWANCE = 4_096

_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}", re.ASCII)
_PATH = re.compile(r"(?:/[A-Za-z0-9_-][A-Za-z0-9._-]{0,39}){1,5}", re.ASCII)
_PORT_80 = re.compile(r"http://[^/]*:0*80/?(?:/.*)?", re.ASCII | re.IGNORECASE)

ONLINE_MODEL = "runs on the servers of Ollama, not on this computer. Choose another model."
# The only format that is asked of a model, whatever the program.
OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "steps": {"type": "array", "items": {"type": "string"}},
        "notes": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["summary", "steps", "notes"],
    "additionalProperties": False,
}


def is_model_name(name: object) -> bool:
    """Says whether a name has the format of a model, as the report accepts it."""
    return isinstance(name, str) and _MODEL.fullmatch(name) is not None


def is_online_model(name: str) -> bool:
    """Says whether Ollama runs this model on its servers: its tag is ``cloud`` or ``...-cloud``."""
    _, colon, tag = name.lower().rpartition(":")
    return bool(colon) and (tag == "cloud" or tag.endswith("-cloud"))


@dataclass(frozen=True, slots=True)
class LoopbackAddress:
    """A checked address: a literal loopback host, a port and a path that can be empty."""

    host: str
    port: int
    path: str = ""

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"http://{host}:{self.port}{self.path}"


def parse_address(text: object, program: Program) -> LoopbackAddress:
    """The address of a program, with its port and its path if they are absent.

    ``ProviderConfigError`` if it is not an address of this computer. The message does not hold it.
    """
    path_rule = "credentials or parameters" if program.path else "credentials, path or parameters"
    refusal = ProviderConfigError(
        f"The {program.label} URL must be http://<loopback address>[:port] "
        f"(127.0.0.1, ::1 or localhost) without {path_rule}."
    )
    if not isinstance(text, str) or not text.isascii():
        raise refusal
    try:
        url = httpx.URL(text)
        host = url.host
        path = url.raw_path.decode("ascii").rstrip("/")
        simple = (
            url.scheme == "http"
            and not url.userinfo
            and "?" not in text
            and "#" not in text
            and (not path or (bool(program.path) and _PATH.fullmatch(path) is not None))
        )
        port = url.port
    except (ValueError, httpx.InvalidURL) as error:
        raise refusal from error
    if port is None:  # httpx also removes the port 80 when it is written
        port = 80 if _PORT_80.fullmatch(text) else program.port
    if not simple or not 0 < port < 65_536:
        raise refusal
    return LoopbackAddress(_loopback_host(host, refusal), port, path or program.path)


def _loopback_host(host: str, refusal: ProviderConfigError) -> str:
    if host.lower() == "localhost":
        return "127.0.0.1"  # never resolved
    try:
        address = ipaddress.ip_address(host)
    except ValueError as error:  # a host name is refused, so that no DNS query is ever made
        raise refusal from error
    # An IPv4 loopback address or exactly ::1; an IPv4 address mapped in IPv6 is refused.
    if (isinstance(address, ipaddress.IPv4Address) and address.is_loopback) or (
        address == ipaddress.IPv6Address("::1")
    ):
        return str(address)
    raise refusal


class LoopbackGuard(httpx.AsyncBaseTransport):
    """Last lock: refuses any request that is not exactly the expected one."""

    def __init__(
        self, inner: httpx.AsyncBaseTransport, *, address: LoopbackAddress, method: str
    ) -> None:
        self._inner = inner
        self._address = address
        self._method = method

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        if (
            url.scheme != "http"
            or url.host != self._address.host
            or (url.port or 80) != self._address.port
            or request.method != self._method
            or url.path != self._address.path
            or url.query
            or url.fragment
        ):
            raise ProviderError("Request refused: the local provider only contacts the loopback.")
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def open_transport() -> httpx.AsyncBaseTransport:
    """The real connections. The tests replace this function, for every local AI."""
    return httpx.AsyncHTTPTransport(
        # Only plain HTTP is sent: no certificate is loaded, which is slow, and none is trusted.
        verify=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
        trust_env=False,
        http2=False,
        retries=0,
        limits=httpx.Limits(max_connections=1, max_keepalive_connections=0),
    )


class LoopbackEndpoint:
    """One method and one path of a local server. Nothing else can be requested with it."""

    def __init__(
        self,
        address: LoopbackAddress,
        method: str,
        path: str,
        *,
        label: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._address = LoopbackAddress(address.host, address.port, address.path + path)
        self._method = method
        self._label = label
        self._transport = transport  # only for the tests: the guard still applies

    async def send(self, content: bytes | None, *, cap: int, timeout_seconds: float) -> bytes:
        """The JSON body of the answer, of at most ``cap`` bytes, or ``ProviderError``."""
        headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
        if content is not None:
            headers["Content-Type"] = "application/json"
        guard = LoopbackGuard(
            self._transport or open_transport(), address=self._address, method=self._method
        )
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
                request = client.build_request(
                    self._method, str(self._address), content=content, headers=headers
                )
                response = await client.send(request, stream=True)
                try:
                    return await self._read(response, cap)
                finally:
                    await response.aclose()
        except (TimeoutError, httpx.TimeoutException):
            raise late(self._label) from None
        except httpx.HTTPError:
            raise ProviderError(
                f"{self._label} is unreachable on the loopback.",
                problem=ProviderProblem.UNREACHABLE,
            ) from None

    async def _read(self, response: httpx.Response, cap: int) -> bytes:
        status = response.status_code
        if 300 <= status < 400:
            raise ProviderError("Redirect refused: it is never followed.")
        if status == httpx.codes.NOT_FOUND:
            raise ProviderError(
                f"{self._label} does not know this model or this endpoint (404).", status=status
            )
        if status in {httpx.codes.UNAUTHORIZED, httpx.codes.FORBIDDEN}:
            raise ProviderError(
                f"{self._label} answered HTTP {status}: it asks for a key, and Patchwork sends "
                "none to an AI of this computer.",
                problem=ProviderProblem.KEY,
                status=status,
            )
        if status != httpx.codes.OK:
            raise ProviderError(f"{self._label} answered HTTP {status}.", status=status)
        content_type = response.headers.get("content-type", "").split(";")[0].strip().lower()
        if content_type != "application/json":
            raise ProviderError(f"{self._label} returned an unexpected content type.")
        chunks: list[bytes] = []
        size = 0
        async for chunk in response.aiter_raw():
            size += len(chunk)
            if size > cap:
                raise ProviderError(f"The {self._label} response is too large.")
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


class LoopbackProvider(ABC):
    """Base of the connectors: each one only writes the body and finds the text of the answer."""

    kind: ProviderKind = "local"

    def __init__(
        self,
        program: Program,
        *,
        base_url: object,
        chat_path: str,
        model: str,
        transport: httpx.AsyncBaseTransport | None,
    ) -> None:
        address = parse_address(base_url, program)
        if not is_model_name(model):
            raise ProviderConfigError(f"Invalid {program.label} model name.")
        if is_online_model(model):
            raise ProviderConfigError(f"This model {ONLINE_MODEL}")
        self.name = program.name
        self.label = program.label
        self.model = model
        self._chat = LoopbackEndpoint(
            address, "POST", chat_path, label=program.label, transport=transport
        )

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
        document = self._document(prompt, min(max_output_bytes, MAX_OUTPUT_TOKENS))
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
        return ProviderError(f"The {self.label} response was truncated (length limit).")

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
