import ssl

import httpx

from patchwork.config import ScanLimits
from patchwork.safety.policy import TargetPolicy, host_header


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
