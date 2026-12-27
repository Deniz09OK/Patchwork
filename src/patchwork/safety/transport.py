import ipaddress
import ssl
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Protocol, runtime_checkable

import httpx

from patchwork.config import ScanLimits
from patchwork.models import TLSMetadata
from patchwork.safety.errors import tls_refusal
from patchwork.safety.policy import TargetPolicy, host_header


@runtime_checkable
class _NetworkStream(Protocol):
    def get_extra_info(self, name: str) -> object: ...


@runtime_checkable
class _SSLObject(Protocol):
    def version(self) -> str | None: ...

    def cipher(self) -> tuple[str, str, int] | None: ...

    def getpeercert(self, binary_form: bool = False) -> dict[str, object]: ...


def _certificate_datetime(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        timestamp = ssl.cert_time_to_seconds(value)
        return datetime.fromtimestamp(timestamp, UTC)
    except (OSError, OverflowError, ValueError):
        return None


def extract_tls_metadata(response: httpx.Response) -> TLSMetadata | None:
    network_stream = response.extensions.get("network_stream")
    if not isinstance(network_stream, _NetworkStream):
        return None
    ssl_object = network_stream.get_extra_info("ssl_object")
    if not isinstance(ssl_object, _SSLObject):
        return None

    protocol_version = ssl_object.version()
    cipher = ssl_object.cipher()
    if protocol_version is None or cipher is None:
        return None
    certificate = ssl_object.getpeercert()
    return TLSMetadata(
        protocol_version=protocol_version,
        cipher_suite=cipher[0],
        certificate_verified=bool(certificate),
        certificate_not_before=_certificate_datetime(certificate.get("notBefore")),
        certificate_not_after=_certificate_datetime(certificate.get("notAfter")),
    )


def _one_of_each_family(addresses: Iterable[str]) -> tuple[str, ...]:
    """The first IPv6 address and the first IPv4 one, in the order received."""
    first: dict[int, str] = {}
    for address in addresses:
        first.setdefault(ipaddress.ip_address(address).version, address)
    return tuple(first.values())


class PinnedTargetTransport(httpx.AsyncBaseTransport):
    """Connects to the validated addresses of the target, never to its name.

    A host can have an address where nothing answers: ``localhost`` often gives ``::1`` first, while
    the server only listens on ``127.0.0.1``. The next address is then tried, one IPv6 and one IPv4
    at most. A refusal of TLS is an answer: no other address is tried. The one that accepts the
    connection is kept for the next requests, as long as it belongs to the host and accepts them.
    """

    def __init__(
        self,
        policy: TargetPolicy,
        limits: ScanLimits,
        *,
        verify: ssl.SSLContext | str | bool = True,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.policy = policy
        connection_limits = httpx.Limits(
            max_connections=limits.max_concurrent_requests,
            max_keepalive_connections=limits.max_concurrent_requests,
        )
        self.transport = (
            httpx.AsyncHTTPTransport(
                verify=verify,
                trust_env=False,
                http2=False,
                limits=connection_limits,
            )
            if transport is None
            else transport
        )
        self._kept: str | None = None

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = self.policy.validate_url(request.url)
        addresses = await self.policy.resolve_addresses(url)
        if self._kept is not None and self._kept in addresses:
            return await self._send(request, url, self._kept)
        *others, last = _one_of_each_family(addresses)
        for address in others:
            try:
                return await self._send(request, url, address)
            except (httpx.ConnectError, httpx.ConnectTimeout) as error:
                if tls_refusal(error) is not None:
                    raise
        return await self._send(request, url, last)

    async def _send(self, request: httpx.Request, url: httpx.URL, address: str) -> httpx.Response:
        headers = request.headers.copy()
        headers["Host"] = host_header(url)
        extensions = dict(request.extensions)
        if url.scheme == "https":
            extensions["sni_hostname"] = url.host.encode("idna").decode("ascii")

        pinned_request = httpx.Request(
            method=request.method,
            url=url.copy_with(host=address),
            headers=headers,
            content=b"",
            extensions=extensions,
        )
        connected = True
        try:
            return await self.transport.handle_async_request(pinned_request)
        except (httpx.ConnectError, httpx.ConnectTimeout):
            connected = False
            raise
        finally:
            self._kept = address if connected else None

    async def aclose(self) -> None:
        await self.transport.aclose()
