import asyncio
import math
import ssl
import time
import warnings
import zlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from http.client import HTTPResponse
from http.cookiejar import Cookie, CookieJar
from types import TracebackType
from urllib.request import Request

import httpx

from patchwork import __version__
from patchwork.config import REQUEST_DURATION_SECONDS, ScanLimits
from patchwork.models import TLSMetadata
from patchwork.response_body import (
    ACCEPTED_ENCODINGS,
    READ_COMPRESSIONS,
    UnfinishedBodyError,
    compression_layers,
    read_body,
)
from patchwork.retry_after import parse_retry_after
from patchwork.safety.errors import (
    LongWaitError,
    NestedCompressionError,
    RedirectPolicyError,
    RepeatedConnectionError,
    RepeatedThrottleError,
    RequestBudgetError,
    ResponseTooLargeError,
    ResponseTooSlowError,
    UnreadCompressionError,
    UnsupportedMethodError,
    tls_refusal,
)
from patchwork.safety.policy import HostResolver, TargetPolicy
from patchwork.safety.rate_limiter import AsyncRateLimiter
from patchwork.safety.transport import PinnedTargetTransport, extract_tls_metadata

USER_AGENT = f"Patchwork/{__version__} (+https://github.com/Deniz09OK/Patchwork)"
MAX_REDIRECTS = 5
MAX_ATTEMPTS = 3
INITIAL_BACKOFF_SECONDS = 1.0
MAX_BACKOFF_SECONDS = 10.0
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
THROTTLE_STATUSES = frozenset({429, 503})


@dataclass(frozen=True, slots=True)
class TargetResponse:
    status_code: int
    headers: httpx.Headers
    url: httpx.URL
    content: bytes
    history: tuple["TargetResponse", ...] = ()
    tls: TLSMetadata | None = None
    #: Vrai si le corps a été coupé à la limite (seulement avec ``truncate=True``).
    truncated: bool = False
    #: True if the compressed data stops before its end: ``content`` is what could be read.
    unfinished: bool = False


def _backoff_delay(attempt: int, requested: float | None = None) -> float:
    delay: float = min(MAX_BACKOFF_SECONDS, INITIAL_BACKOFF_SECONDS * 2 ** (attempt - 1))
    return delay if requested is None else max(delay, requested)


def _duration_text(seconds: float) -> str:
    """A wait as it is shown. A huge one, which can be infinite, is not written with its digits."""
    return "more than a day" if seconds > 86_400 else f"{math.ceil(seconds)} s"


def _invalid_location(error: Exception) -> bool:
    """httpx raises its InvalidURL as it is, or hides it behind a RemoteProtocolError.

    For a malformed international host name, such as ``xn--``, it lets a UnicodeError through.
    """
    return isinstance(error, httpx.InvalidURL | UnicodeError) or isinstance(
        error.__context__, httpx.InvalidURL
    )


class _TargetCookies(CookieJar):
    """Keeps the cookies of the target in memory and sends them back to it, as a browser does.

    For a header that it cannot read, such as ``Max-Age`` without a value, Python writes a warning
    of 14 lines on the terminal. Only this warning is hidden, and only here. Nothing is awaited in
    this method: the filter never covers another request.
    """

    def extract_cookies(self, response: HTTPResponse, request: Request) -> None:
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", category=UserWarning, module=r"http\.cookiejar\Z")
            super().extract_cookies(response, request)

    def set_cookie(self, cookie: Cookie) -> None:
        """Does not keep a cookie that httpx cannot send: a request header is in ASCII only.

        The value that this cookie replaces is not sent back either: the target has changed it.
        """
        super().set_cookie(cookie)
        if not (cookie.name.isascii() and (cookie.value or "").isascii()):
            self.clear(cookie.domain, cookie.path, cookie.name)


class TargetClient:
    def __init__(
        self,
        *,
        limits: ScanLimits | None = None,
        allow_private: bool = False,
        verify: ssl.SSLContext | str | bool = True,
        resolver: HostResolver | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        max_requests: int | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], Awaitable[None]] = asyncio.sleep,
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
        self._sleeper = sleeper
        self._clock = clock
        self._max_requests = max_requests
        self._requests_sent = 0
        self._scan_deadline = self._clock() + self.limits.scan_duration_seconds
        self._client = httpx.AsyncClient(
            transport=self.transport,
            trust_env=False,
            follow_redirects=False,
            timeout=httpx.Timeout(self.limits.request_timeout_seconds),
            headers={"User-Agent": USER_AGENT, "Accept-Encoding": ACCEPTED_ENCODINGS},
            cookies=_TargetCookies(),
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

    async def get(
        self,
        url: str,
        *,
        follow_redirects: bool = True,
        max_attempts: int = MAX_ATTEMPTS,
        truncate: bool = False,
    ) -> TargetResponse:
        return await self.request(
            "GET",
            url,
            follow_redirects=follow_redirects,
            max_attempts=max_attempts,
            truncate=truncate,
        )

    async def head(
        self, url: str, *, follow_redirects: bool = True, max_attempts: int = MAX_ATTEMPTS
    ) -> TargetResponse:
        return await self.request(
            "HEAD", url, follow_redirects=follow_redirects, max_attempts=max_attempts
        )

    async def request(
        self,
        method: str,
        url: str,
        *,
        follow_redirects: bool = True,
        max_attempts: int = MAX_ATTEMPTS,
        truncate: bool = False,
    ) -> TargetResponse:
        """Envoie une requête ; ``max_attempts=1`` interdit toute nouvelle tentative.

        ``truncate=True`` coupe le corps à la limite au lieu de refuser la réponse.
        """
        method = method.upper()
        if method not in {"GET", "HEAD"}:
            raise UnsupportedMethodError("Only the GET and HEAD methods are allowed.")

        current_url = self.transport.policy.validate_url(url)
        history: list[TargetResponse] = []
        redirect_count = 0
        throttled_responses = 0
        connection_errors = 0
        async with asyncio.timeout(self._remaining_scan_time()):
            while True:
                try:
                    result = await self._send_once(method, current_url, truncate)
                except (httpx.ConnectError, httpx.ConnectTimeout, ssl.SSLError) as error:
                    # httpx does not translate an SSLError that comes after the handshake.
                    refusal = tls_refusal(error)
                    if refusal is not None:
                        raise refusal from error
                    throttled_responses = 0
                    connection_errors += 1
                    if connection_errors >= max_attempts:
                        raise RepeatedConnectionError(
                            "The target is still unreachable after three attempts."
                            if max_attempts == MAX_ATTEMPTS
                            else "The target is unreachable: no further attempt."
                        ) from error
                    await self._sleeper(_backoff_delay(connection_errors))
                    continue

                connection_errors = 0
                if result.status_code in THROTTLE_STATUSES:
                    throttled_responses += 1
                    requested_wait = parse_retry_after(result.headers.get("retry-after"))
                    if requested_wait is not None and requested_wait > MAX_BACKOFF_SECONDS:
                        sentence = (
                            "The target is rate limiting (429/503) and asks to wait "
                            f"{_duration_text(requested_wait)}: no further attempt. "
                            "Scan it again later."
                        )
                        raise LongWaitError(sentence)
                    if throttled_responses >= max_attempts:
                        raise RepeatedThrottleError(
                            "The target returned three consecutive 429/503 responses. "
                            "Scan it again later."
                            if max_attempts == MAX_ATTEMPTS
                            else "The target is rate limiting (429/503): no further attempt."
                        )
                    await self._sleeper(_backoff_delay(throttled_responses, requested_wait))
                    continue

                throttled_responses = 0
                result = replace(result, history=tuple(history))
                location = result.headers.get("location")
                if (
                    not follow_redirects
                    or result.status_code not in REDIRECT_STATUSES
                    or location is None
                ):
                    return result
                if redirect_count == MAX_REDIRECTS:
                    raise RedirectPolicyError("The maximum number of redirects is exceeded.")

                history.append(result)
                current_url = self.transport.policy.validate_redirect(current_url, location)
                redirect_count += 1

    def check_scan_time(self) -> None:
        """Raises ``TimeoutError`` once the maximum scan duration is exceeded.

        Each request checks it. The work done between two requests, such as the analysis of a page,
        must check it too.
        """
        self._remaining_scan_time()

    def _remaining_scan_time(self) -> float:
        remaining = self._scan_deadline - self._clock()
        if remaining <= 0:
            raise TimeoutError("The maximum scan duration is exceeded.")
        return remaining

    async def _send_once(self, method: str, url: httpx.URL, truncate: bool) -> TargetResponse:
        # Le budget compte chaque requête réellement émise, nouvelles tentatives comprises.
        if self._max_requests is not None and self._requests_sent >= self._max_requests:
            raise RequestBudgetError("The maximum request budget is exhausted.")
        self._requests_sent += 1
        await self.rate_limiter.acquire()
        async with self._semaphore:
            limit = asyncio.timeout(REQUEST_DURATION_SECONDS)
            try:
                async with limit:
                    return await self._exchange(method, url, truncate)
            except TimeoutError as error:
                if not limit.expired():
                    raise
                sentence = f"The response was not complete after {REQUEST_DURATION_SECONDS} s."
                raise ResponseTooSlowError(sentence) from error

    async def _exchange(self, method: str, url: httpx.URL, truncate: bool) -> TargetResponse:
        request = self._client.build_request(method, url)
        try:
            response = await self._client.send(request, stream=True, follow_redirects=False)
        except (httpx.InvalidURL, httpx.RemoteProtocolError, UnicodeError) as error:
            # httpx analyse l'en-tête Location avant nous : une URL malformée est une
            # redirection refusée, pas une erreur de programme ni une réponse illisible.
            if _invalid_location(error):
                raise RedirectPolicyError("The redirect contains an invalid URL.") from error
            raise
        try:
            unfinished = False
            try:
                content, truncated = await self._read_bounded(response, truncate)
            except UnfinishedBodyError as error:
                content, truncated, unfinished = error.content, False, True
            return TargetResponse(
                status_code=response.status_code,
                headers=response.headers,
                url=response.url,
                content=content,
                tls=extract_tls_metadata(response),
                truncated=truncated,
                unfinished=unfinished,
            )
        finally:
            await response.aclose()

    async def _read_bounded(
        self, response: httpx.Response, truncate: bool = False
    ) -> tuple[bytes, bool]:
        limit = self.limits.max_response_bytes
        content_length = response.headers.get("content-length")
        if not truncate and response.request.method != "HEAD" and content_length is not None:
            try:
                declared_size = int(content_length)
            except ValueError:
                declared_size = -1
            if declared_size > limit:
                raise ResponseTooLargeError("The response exceeds the maximum allowed size.")

        layers = compression_layers(response.headers.get_list("content-encoding"))
        if len(layers) > 1:
            raise NestedCompressionError(
                "The response is compressed more than once: its body is not read."
            )
        compression = layers[0] if layers else None
        if compression is not None and compression not in READ_COMPRESSIONS:
            raise UnreadCompressionError(
                f"The response is compressed with {compression}, which Patchwork does not read."
            )
        assert isinstance(response.stream, httpx.AsyncByteStream)
        try:
            content, cut = await read_body(response.stream, compression, limit)
        except zlib.error as error:
            raise httpx.DecodingError("Invalid compressed data.") from error
        if cut and not truncate:
            raise ResponseTooLargeError("The response exceeds the maximum allowed size.")
        return content, cut
