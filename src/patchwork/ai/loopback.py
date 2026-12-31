"""Connections to the local AIs: only towards a literal loopback address (``127.0.0.0/8`` or
``::1``), in HTTP. What reads the answers is in ``exchange.py``, with its protections.

Protections, the same for every program:

- the address is checked before any call: ``http`` only, a literal loopback IP address (or
  ``localhost``, replaced with ``127.0.0.1`` **without a resolution**), no credentials, parameters
  or fragment, and at most a simple path. Any other host name is refused: no DNS query is ever made;
- a ``LoopbackEndpoint`` can only send one method to one path;
- HTTP/2 and compression are off, and no key is ever sent;
- a model that Ollama runs on its own servers is refused.
"""

import ipaddress
import re
import ssl
from dataclasses import dataclass

import httpx

from patchwork.ai.exchange import RequestGuard, exchange, is_model_name
from patchwork.ai.programs import Program
from patchwork.ai.types import ProviderConfigError, ProviderError, ProviderProblem

_PATH = re.compile(r"(?:/[A-Za-z0-9_-][A-Za-z0-9._-]{0,39}){1,5}", re.ASCII)
_PORT_80 = re.compile(r"http://[^/]*:0*80/?(?:/.*)?", re.ASCII | re.IGNORECASE)

ONLINE_MODEL = "runs on the servers of Ollama, not on this computer. Choose another model."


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


class LoopbackGuard(RequestGuard):
    """Only lets the expected request through, towards the loopback."""

    def __init__(
        self, inner: httpx.AsyncBaseTransport, *, address: LoopbackAddress, method: str
    ) -> None:
        super().__init__(
            inner,
            scheme="http",
            host=address.host,
            port=address.port,
            path=address.path,
            method=method,
            refusal="Request refused: the local provider only contacts the loopback.",
        )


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
        return await exchange(
            LoopbackGuard(
                self._transport or open_transport(), address=self._address, method=self._method
            ),
            method=self._method,
            url=str(self._address),
            content=content,
            cap=cap,
            timeout_seconds=timeout_seconds,
            label=self._label,
            unreachable=f"{self._label} is unreachable on the loopback.",
            refusal=self._refusal,
        )

    def _refusal(self, response: httpx.Response) -> ProviderError | None:
        status = response.status_code
        if status == httpx.codes.NOT_FOUND:
            return ProviderError(
                f"{self._label} does not know this model or this endpoint (404).", status=status
            )
        if status in {httpx.codes.UNAUTHORIZED, httpx.codes.FORBIDDEN}:
            return ProviderError(
                f"{self._label} answered HTTP {status}: it asks for a key, and Patchwork sends "
                "none to an AI of this computer.",
                problem=ProviderProblem.KEY,
                status=status,
            )
        return None


def loopback_chat(
    program: Program,
    *,
    base_url: object,
    path: str,
    model: object,
    transport: httpx.AsyncBaseTransport | None,
) -> LoopbackEndpoint:
    """Where the texts go, or ``ProviderConfigError`` for another computer or a cloud model."""
    address = parse_address(base_url, program)
    if isinstance(model, str) and is_model_name(model) and is_online_model(model):
        raise ProviderConfigError(f"This model {ONLINE_MODEL}")
    return LoopbackEndpoint(address, "POST", path, label=program.label, transport=transport)
