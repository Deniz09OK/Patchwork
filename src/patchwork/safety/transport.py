import ssl
from datetime import UTC, datetime
from typing import Protocol, runtime_checkable

import httpx

from patchwork.config import ScanLimits
from patchwork.models import TLSMetadata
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


class PinnedTargetTransport(httpx.AsyncBaseTransport):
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

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = self.policy.validate_url(request.url)
        address = await self.policy.resolve_public_address(url)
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
        return await self.transport.handle_async_request(pinned_request)

    async def aclose(self) -> None:
        await self.transport.aclose()
