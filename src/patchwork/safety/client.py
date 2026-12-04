import asyncio
import ssl
from dataclasses import dataclass
from types import TracebackType

import httpx

from patchwork import __version__
from patchwork.config import ScanLimits
from patchwork.safety.errors import (
    RedirectPolicyError,
    ResponseTooLargeError,
    UnsupportedMethodError,
)
from patchwork.safety.policy import HostResolver, TargetPolicy
from patchwork.safety.rate_limiter import AsyncRateLimiter
from patchwork.safety.transport import PinnedTargetTransport

USER_AGENT = f"Patchwork/{__version__} (+https://github.com/Deniz09OK/Patchwork)"
MAX_REDIRECTS = 5
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


@dataclass(frozen=True, slots=True)
class TargetResponse:
    status_code: int
    headers: httpx.Headers
    url: httpx.URL
    content: bytes
    history: tuple["TargetResponse", ...] = ()


class TargetClient:
    def __init__(
        self,
        *,
        limits: ScanLimits | None = None,
        allow_private: bool = False,
        verify: ssl.SSLContext | str | bool = True,
        resolver: HostResolver | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.limits = ScanLimits() if limits is None else limits
        policy = TargetPolicy(allow_private=allow_private, resolver=resolver)
        self.transport = PinnedTargetTransport(
            policy,
            self.limits,
            verify=verify,
            transport=transport,
        )
        self.rate_limiter = AsyncRateLimiter(self.limits.requests_per_second)
        self._semaphore = asyncio.Semaphore(self.limits.max_concurrent_requests)
        self._client = httpx.AsyncClient(
            transport=self.transport,
            trust_env=False,
            follow_redirects=False,
            timeout=httpx.Timeout(self.limits.request_timeout_seconds),
            headers={"User-Agent": USER_AGENT},
        )

    async def __aenter__(self) -> "TargetClient":
        await self._client.__aenter__()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def get(self, url: str, *, follow_redirects: bool = True) -> TargetResponse:
        return await self.request("GET", url, follow_redirects=follow_redirects)

    async def head(self, url: str, *, follow_redirects: bool = True) -> TargetResponse:
        return await self.request("HEAD", url, follow_redirects=follow_redirects)

    async def request(
        self,
        method: str,
        url: str,
        *,
        follow_redirects: bool = True,
    ) -> TargetResponse:
        method = method.upper()
        if method not in {"GET", "HEAD"}:
            raise UnsupportedMethodError("Seules les méthodes GET et HEAD sont autorisées.")

        current_url = self.transport.policy.validate_url(url)
        history: list[TargetResponse] = []
        redirect_count = 0
        async with asyncio.timeout(self.limits.scan_duration_seconds):
            while True:
                result = await self._send_once(method, current_url)
                result = TargetResponse(
                    status_code=result.status_code,
                    headers=result.headers,
                    url=result.url,
                    content=result.content,
                    history=tuple(history),
                )
                location = result.headers.get("location")
                if (
                    not follow_redirects
                    or result.status_code not in REDIRECT_STATUSES
                    or location is None
                ):
                    return result
                if redirect_count == MAX_REDIRECTS:
                    raise RedirectPolicyError("Le nombre maximal de redirections est dépassé.")

                history.append(result)
                current_url = self.transport.policy.validate_redirect(current_url, location)
                redirect_count += 1

    async def _send_once(self, method: str, url: httpx.URL) -> TargetResponse:
        await self.rate_limiter.acquire()
        async with self._semaphore:
            request = self._client.build_request(method, url)
            response = await self._client.send(request, stream=True, follow_redirects=False)
            try:
                content = await self._read_bounded(response)
                return TargetResponse(
                    status_code=response.status_code,
                    headers=response.headers,
                    url=response.url,
                    content=content,
                )
            finally:
                await response.aclose()

    async def _read_bounded(self, response: httpx.Response) -> bytes:
        content_length = response.headers.get("content-length")
        if response.request.method != "HEAD" and content_length is not None:
            try:
                declared_size = int(content_length)
            except ValueError:
                declared_size = -1
            if declared_size > self.limits.max_response_bytes:
                raise ResponseTooLargeError("La réponse dépasse la taille maximale autorisée.")

        content = bytearray()
        async for chunk in response.aiter_bytes():
            if len(content) + len(chunk) > self.limits.max_response_bytes:
                raise ResponseTooLargeError("La réponse dépasse la taille maximale autorisée.")
            content.extend(chunk)
        return bytes(content)
