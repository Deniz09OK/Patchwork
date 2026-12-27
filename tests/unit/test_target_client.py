import asyncio
import gzip
import time
import warnings
import zlib
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from http.cookiejar import CookieJar

import httpx
import pytest

from patchwork.config import ScanLimits
from patchwork.safety.client import TargetClient
from patchwork.safety.errors import (
    InvalidTargetError,
    LongWaitError,
    NestedCompressionError,
    NonPublicAddressError,
    RedirectPolicyError,
    RepeatedConnectionError,
    RepeatedThrottleError,
    ResponseTooLargeError,
    ResponseTooSlowError,
    UnreadCompressionError,
    UnsupportedMethodError,
    describe_error,
)
from patchwork.safety.policy import TargetPolicy
from patchwork.safety.transport import PinnedTargetTransport
from tests.fakes import FakeResolver, RecordingTransport, no_sleep

PUBLIC_IP = "93.184.216.34"


def client_with(
    transport: RecordingTransport,
    *responses: tuple[str, ...],
    allow_private: bool = False,
    max_response_bytes: int = 1024,
    clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> TargetClient:
    return TargetClient(
        limits=ScanLimits(requests_per_second=10, max_response_bytes=max_response_bytes),
        allow_private=allow_private,
        resolver=FakeResolver(*responses),
        transport=transport,
        clock=clock,
        sleeper=sleeper,
    )


@pytest.mark.asyncio
async def test_https_request_is_pinned_without_losing_host_or_sni() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == PUBLIC_IP
        assert request.headers["Host"] == "example.com"
        assert request.headers["User-Agent"].startswith("Patchwork/")
        assert request.extensions["sni_hostname"] == "example.com"
        return httpx.Response(200, content=b"secure")

    transport = RecordingTransport(handler)
    async with client_with(transport, (PUBLIC_IP,)) as client:
        response = await client.get("https://example.com/path?q=1")

    assert response.url.host == "example.com"
    assert response.content == b"secure"
    assert transport.closed is True


@pytest.mark.asyncio
async def test_http_request_does_not_set_sni_and_head_is_allowed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "HEAD"
        assert "sni_hostname" not in request.extensions
        return httpx.Response(204)

    transport = RecordingTransport(handler)
    async with client_with(transport, (PUBLIC_IP,)) as client:
        response = await client.head("http://example.com")

    assert response.status_code == 204


@pytest.mark.asyncio
async def test_head_ignores_the_resource_size_advertised_in_content_length() -> None:
    transport = RecordingTransport(
        lambda request: httpx.Response(
            200,
            headers={"Content-Length": str(10 * 1024 * 1024)},
            content=b"",
        )
    )
    async with client_with(transport, (PUBLIC_IP,), max_response_bytes=10) as client:
        response = await client.head("https://example.com/large-file")

    assert response.content == b""


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.8",
        "192.168.1.8",
        "169.254.169.254",
        "0.0.0.0",
        "::1",
        "fc00::1",
        "::ffff:127.0.0.1",
    ],
)
async def test_non_public_addresses_are_refused(address: str) -> None:
    transport = RecordingTransport(lambda request: httpx.Response(200))
    async with client_with(transport, (address,)) as client:
        with pytest.raises(NonPublicAddressError):
            await client.get("https://example.com")

    assert transport.requests == []


@pytest.mark.asyncio
async def test_one_non_public_address_refuses_the_whole_resolution() -> None:
    transport = RecordingTransport(lambda request: httpx.Response(200))
    async with client_with(transport, (PUBLIC_IP, "10.0.0.1")) as client:
        with pytest.raises(NonPublicAddressError):
            await client.get("https://example.com")


@pytest.mark.asyncio
async def test_allow_private_permits_a_lab_target() -> None:
    transport = RecordingTransport(lambda request: httpx.Response(200, content=b"lab"))
    async with client_with(transport, ("127.0.0.1",), allow_private=True) as client:
        response = await client.get("http://127.0.0.1:8000")

    assert response.content == b"lab"


@pytest.mark.asyncio
@pytest.mark.parametrize("addresses", [(), ("not-an-ip",)])
async def test_invalid_dns_answers_are_refused(addresses: tuple[str, ...]) -> None:
    transport = RecordingTransport(lambda request: httpx.Response(200))
    async with client_with(transport, addresses) as client:
        with pytest.raises(InvalidTargetError):
            await client.get("https://example.com")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "not a url",
        "http://[::1",
        "http:///path",
        "ftp://example.com",
        "file:///etc/passwd",
        "https://user:password@example.com",
    ],
)
async def test_invalid_or_forbidden_target_urls_are_refused(url: str) -> None:
    transport = RecordingTransport(lambda request: httpx.Response(200))
    async with client_with(transport, (PUBLIC_IP,)) as client:
        with pytest.raises(InvalidTargetError):
            await client.get(url)


@pytest.mark.asyncio
async def test_dns_rebinding_on_a_later_request_is_refused() -> None:
    transport = RecordingTransport(lambda request: httpx.Response(200))
    resolver = FakeResolver((PUBLIC_IP,), ("127.0.0.1",))
    async with TargetClient(
        limits=ScanLimits(requests_per_second=10),
        resolver=resolver,
        transport=transport,
    ) as client:
        await client.get("https://example.com")
        with pytest.raises(NonPublicAddressError):
            await client.get("https://example.com")

    assert transport.requests[0].url.host == PUBLIC_IP
    assert len(resolver.calls) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["POST", "OPTIONS", "DELETE"])
async def test_unsafe_methods_are_refused(method: str) -> None:
    transport = RecordingTransport(lambda request: httpx.Response(200))
    async with client_with(transport, (PUBLIC_IP,)) as client:
        with pytest.raises(UnsupportedMethodError):
            await client.request(method, "https://example.com")


@pytest.mark.asyncio
async def test_same_origin_redirects_are_followed_and_recorded() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/start":
            return httpx.Response(302, headers={"Location": "/next"})
        return httpx.Response(200, content=b"done")

    transport = RecordingTransport(handler)
    async with client_with(transport, (PUBLIC_IP,)) as client:
        response = await client.get("https://example.com/start")

    assert response.content == b"done"
    assert len(response.history) == 1
    assert len(transport.requests) == 2


@pytest.mark.asyncio
async def test_redirects_can_be_disabled() -> None:
    transport = RecordingTransport(
        lambda request: httpx.Response(302, headers={"Location": "/next"})
    )
    async with client_with(transport, (PUBLIC_IP,)) as client:
        response = await client.get("https://example.com", follow_redirects=False)

    assert response.status_code == 302
    assert response.history == ()


@pytest.mark.asyncio
async def test_redirect_without_location_is_returned() -> None:
    transport = RecordingTransport(lambda request: httpx.Response(302))
    async with client_with(transport, (PUBLIC_IP,)) as client:
        response = await client.get("https://example.com")

    assert response.status_code == 302


@pytest.mark.asyncio
async def test_cross_origin_redirect_is_refused() -> None:
    transport = RecordingTransport(
        lambda request: httpx.Response(302, headers={"Location": "https://other.example/"})
    )
    async with client_with(transport, (PUBLIC_IP,)) as client:
        with pytest.raises(RedirectPolicyError):
            await client.get("https://example.com")

    assert len(transport.requests) == 1


@pytest.mark.asyncio
async def test_redirect_loop_is_stopped() -> None:
    transport = RecordingTransport(
        lambda request: httpx.Response(302, headers={"Location": "/loop"})
    )
    async with client_with(transport, (PUBLIC_IP,)) as client:
        with pytest.raises(RedirectPolicyError, match="maximum number of redirects"):
            await client.get("https://example.com/loop")

    assert len(transport.requests) == 6


@pytest.mark.asyncio
async def test_declared_response_size_is_bounded() -> None:
    transport = RecordingTransport(
        lambda request: httpx.Response(200, headers={"Content-Length": "100"}, content=b"small")
    )
    async with client_with(transport, (PUBLIC_IP,), max_response_bytes=10) as client:
        with pytest.raises(ResponseTooLargeError):
            await client.get("https://example.com")


@pytest.mark.asyncio
async def test_streamed_response_size_is_bounded() -> None:
    class ChunkedStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b"four"
            yield b"too much"

    transport = RecordingTransport(lambda request: httpx.Response(200, stream=ChunkedStream()))
    async with client_with(transport, (PUBLIC_IP,), max_response_bytes=5) as client:
        with pytest.raises(ResponseTooLargeError):
            await client.get("https://example.com")


@pytest.mark.asyncio
async def test_invalid_content_length_does_not_bypass_the_stream_limit() -> None:
    transport = RecordingTransport(
        lambda request: httpx.Response(200, headers={"Content-Length": "invalid"}, content=b"ok")
    )
    async with client_with(transport, (PUBLIC_IP,)) as client:
        response = await client.get("https://example.com")

    assert response.content == b"ok"


# --- Compressed bodies: one compression, decompressed within the limit ---


def compressed(body: bytes, *encodings: str, status: int = 200) -> httpx.Response:
    async def stream() -> AsyncIterator[bytes]:
        yield body

    headers = [("Content-Encoding", encoding) for encoding in encodings]
    return httpx.Response(status, headers=headers, content=stream())


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("encoding", "body"),
    [
        ("gzip", gzip.compress(b"page")),
        ("deflate", zlib.compress(b"page")),
        ("X-Gzip", gzip.compress(b"page")),
        ("identity", b"page"),
        ("utf-8", b"page"),  # not a compression: the body is read as it is
        ("utf-8, GZIP", gzip.compress(b"page")),
    ],
    ids=["gzip", "deflate", "x-gzip", "identity", "utf-8", "utf-8 and gzip"],
)
async def test_one_compression_is_read(encoding: str, body: bytes) -> None:
    transport = RecordingTransport(lambda request: compressed(body, encoding))
    async with client_with(transport, (PUBLIC_IP,)) as client:
        response = await client.get("https://example.com")

    assert response.content == b"page" and not response.unfinished
    assert transport.requests[0].headers["Accept-Encoding"] == "gzip, deflate"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("encoding", "name"),
    [("br", "br"), ("ZSTD", "zstd"), ("compress", "compress"), ("x-compress", "compress")],
)
@pytest.mark.parametrize("status", [200, 302, 404, 503])
@pytest.mark.parametrize("truncate", [False, True])
async def test_a_compression_that_patchwork_does_not_read_is_refused(
    encoding, name, status, truncate
) -> None:
    """The bytes of the page are never taken for its text."""
    transport = RecordingTransport(lambda request: compressed(b"page", encoding, status=status))

    async with client_with(transport, (PUBLIC_IP,)) as client:
        with pytest.raises(UnreadCompressionError) as raised:
            await client.get("https://example.com", truncate=truncate)

    assert str(raised.value) == (
        f"The response is compressed with {name}, which Patchwork does not read."
    )
    assert type(raised.value) is UnreadCompressionError and len(transport.requests) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("truncate", [False, True])
async def test_compressed_data_that_stops_too_early_is_kept_and_marked(truncate: bool) -> None:
    body = gzip.compress(b"page")[:-4]
    transport = RecordingTransport(lambda request: compressed(body, "gzip"))

    async with client_with(transport, (PUBLIC_IP,)) as client:
        response = await client.get("https://example.com", truncate=truncate)

    assert (response.content, response.unfinished, response.truncated) == (b"page", True, False)
    assert len(transport.requests) == 1


@pytest.mark.asyncio
async def test_the_end_of_a_page_is_the_one_of_its_last_address() -> None:
    """The body of a redirect is not read by anybody: only the last answer counts."""

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            answer = compressed(gzip.compress(b"moved")[:-4], "gzip", status=302)
            answer.headers["Location"] = "/page"
            return answer
        return compressed(gzip.compress(b"page"), "gzip")

    transport = RecordingTransport(respond)
    async with client_with(transport, (PUBLIC_IP,)) as client:
        response = await client.get("https://example.com")

    assert (response.content, response.unfinished) == (b"page", False)
    assert [item.unfinished for item in response.history] == [True]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "encodings", [("gzip, gzip",), ("gzip", "deflate"), ("gzip, br, gzip",), ("br, gzip",)]
)
@pytest.mark.parametrize("status", [200, 302, 404, 503])
@pytest.mark.parametrize("truncate", [False, True])
async def test_a_body_that_is_compressed_twice_is_refused(encodings, status, truncate) -> None:
    body = gzip.compress(gzip.compress(b"page"))
    transport = RecordingTransport(lambda request: compressed(body, *encodings, status=status))

    async with client_with(transport, (PUBLIC_IP,)) as client:
        with pytest.raises(NestedCompressionError, match="compressed more than once"):
            await client.get("https://example.com", truncate=truncate)

    assert len(transport.requests) == 1


@pytest.mark.asyncio
async def test_the_size_limit_applies_to_the_decompressed_body() -> None:
    body = gzip.compress(b"a" * 5000)
    transport = RecordingTransport(lambda request: compressed(body, "gzip"))

    async with client_with(transport, (PUBLIC_IP,), max_response_bytes=1024) as client:
        with pytest.raises(ResponseTooLargeError):
            await client.get("https://example.com")
        cut = await client.get("https://example.com", truncate=True)

    assert (cut.content, cut.truncated) == (b"a" * 1024, True)


@pytest.mark.asyncio
async def test_a_compressed_body_that_is_damaged_is_an_http_error() -> None:
    transport = RecordingTransport(lambda request: compressed(b"not compressed", "gzip"))

    async with client_with(transport, (PUBLIC_IP,)) as client:
        with pytest.raises(httpx.DecodingError) as caught:
            await client.get("https://example.com")

    assert describe_error(caught.value) == (
        "The body of the response cannot be decompressed (DecodingError)."
    )


# --- Duration of one request, from its sending to the end of the response ---


class SlowStream(httpx.AsyncByteStream):
    """Always sends another byte: the time without receiving data stays short."""

    async def __aiter__(self) -> AsyncIterator[bytes]:
        while True:
            yield b"a"
            await asyncio.sleep(0.01)


@pytest.mark.asyncio
async def test_a_response_that_never_ends_is_stopped_and_not_requested_again(monkeypatch) -> None:
    monkeypatch.setattr("patchwork.safety.client.REQUEST_DURATION_SECONDS", 0.1)
    transport = RecordingTransport(lambda request: httpx.Response(200, stream=SlowStream()))

    async with client_with(transport, (PUBLIC_IP,), max_response_bytes=1_000_000) as client:
        with pytest.raises(ResponseTooSlowError, match=r"not complete after 0\.1 s\.$"):
            await client.get("https://example.com")

    assert len(transport.requests) == 1


@pytest.mark.asyncio
async def test_the_wait_for_the_headers_counts_in_the_duration(monkeypatch) -> None:
    class SilentTransport(RecordingTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            await asyncio.sleep(60)
            raise AssertionError("the request must be stopped")

    monkeypatch.setattr("patchwork.safety.client.REQUEST_DURATION_SECONDS", 0.1)
    transport = SilentTransport(lambda request: httpx.Response(200))

    async with client_with(transport, (PUBLIC_IP,)) as client:
        with pytest.raises(ResponseTooSlowError):
            await client.get("https://example.com")

    assert len(transport.requests) == 1


@pytest.mark.asyncio
async def test_the_end_of_the_scan_during_a_request_is_not_a_slow_response() -> None:
    now = [0.0]
    transport = RecordingTransport(lambda request: httpx.Response(200, stream=SlowStream()))

    async with client_with(
        transport, (PUBLIC_IP,), max_response_bytes=1_000_000, clock=lambda: now[0]
    ) as client:
        now[0] = 299.9
        with pytest.raises(TimeoutError):
            await client.get("https://example.com")


@pytest.mark.asyncio
async def test_a_timeout_of_the_system_is_not_a_slow_response() -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise TimeoutError("system")

    async with client_with(RecordingTransport(fail), (PUBLIC_IP,)) as client:
        with pytest.raises(TimeoutError, match="system"):
            await client.get("https://example.com")


@pytest.mark.asyncio
async def test_transport_uses_the_real_transport_by_default() -> None:
    transport = PinnedTargetTransport(
        TargetPolicy(resolver=FakeResolver((PUBLIC_IP,))),
        ScanLimits(),
    )

    assert isinstance(transport.transport, httpx.AsyncHTTPTransport)
    await transport.aclose()


@pytest.mark.asyncio
async def test_throttled_responses_are_retried_with_exponential_backoff() -> None:
    statuses = iter([503, 429, 200])
    transport = RecordingTransport(lambda request: httpx.Response(next(statuses)))
    delays: list[float] = []

    async def sleep(delay: float) -> None:
        delays.append(delay)

    async with client_with(transport, (PUBLIC_IP,), sleeper=sleep) as client:
        response = await client.get("https://example.com")

    assert response.status_code == 200
    assert delays == [1.0, 2.0]
    assert len(transport.requests) == 3


@pytest.mark.asyncio
async def test_repeated_throttled_responses_stop_the_request() -> None:
    transport = RecordingTransport(lambda request: httpx.Response(503))
    delays: list[float] = []

    async def sleep(delay: float) -> None:
        delays.append(delay)

    async with client_with(transport, (PUBLIC_IP,), sleeper=sleep) as client:
        with pytest.raises(RepeatedThrottleError, match="three consecutive 429/503 responses"):
            await client.get("https://example.com")

    assert delays == [1.0, 2.0]
    assert len(transport.requests) == 3


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("retry_after", "expected_delay"),
    [
        ("10", 10.0),
        ("invalid", 1.0),
        ("Thu, 01 Jan 1970 00:00:00 GMT", 1.0),
        ("Thu, 01 Jan 1970 00:00:00 -0000", 1.0),
    ],
)
async def test_retry_after_is_parsed_and_bounded(retry_after: str, expected_delay: float) -> None:
    statuses = iter([429, 200])

    def handler(request: httpx.Request) -> httpx.Response:
        status = next(statuses)
        headers = {"Retry-After": retry_after} if status == 429 else None
        return httpx.Response(status, headers=headers)

    transport = RecordingTransport(handler)
    delays: list[float] = []

    async def sleep(delay: float) -> None:
        delays.append(delay)

    async with client_with(transport, (PUBLIC_IP,), sleeper=sleep) as client:
        response = await client.get("https://example.com")

    assert response.status_code == 200
    assert delays == [expected_delay]


IMPOSSIBLE_WAITS = {
    "time zone too far east": "Sat, 05 Dec 2026 12:00:00 +99999999999999999",
    "time zone too far west": "Sat, 05 Dec 2026 12:00:00 -99999999999999",
}


@pytest.mark.asyncio
@pytest.mark.parametrize("retry_after", IMPOSSIBLE_WAITS.values(), ids=IMPOSSIBLE_WAITS)
async def test_an_impossible_retry_after_is_ignored(retry_after: str) -> None:
    answers = iter([httpx.Response(429, headers={"Retry-After": retry_after}), httpx.Response(200)])
    delays: list[float] = []

    async def sleep(delay: float) -> None:
        delays.append(delay)

    transport = RecordingTransport(lambda request: next(answers))
    async with client_with(transport, (PUBLIC_IP,), sleeper=sleep) as client:
        response = await client.get("https://example.com")

    assert response.status_code == 200
    assert delays == [1.0]


def in_one_hour() -> str:
    return format_datetime(datetime.now(UTC) + timedelta(hours=1), usegmt=True)


LONG_WAITS = {
    "just over the limit": (lambda: "11", "11 s"),
    "one minute": (lambda: "60", "60 s"),
    "date in one hour": (in_one_hour, r"3(?:5\d\d|600) s"),
    "one day": (lambda: "86400", "86400 s"),
    "number too large for a float": (lambda: "9" * 400, "more than a day"),
    "number too large for an integer": (lambda: "9" * 5000, "more than a day"),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [429, 503])
@pytest.mark.parametrize("max_attempts", [1, 3])
@pytest.mark.parametrize(("retry_after", "wait"), LONG_WAITS.values(), ids=LONG_WAITS)
async def test_a_long_wait_stops_the_request_at_once(
    status: int, max_attempts: int, retry_after: Callable[[], str], wait: str
) -> None:
    sentence = rf"asks to wait {wait}: no further attempt\. Scan it again later\.$"
    answer = httpx.Response(status, headers={"Retry-After": retry_after()})
    transport = RecordingTransport(lambda request: answer)
    delays: list[float] = []

    async def sleep(delay: float) -> None:
        delays.append(delay)

    async with client_with(transport, (PUBLIC_IP,), sleeper=sleep) as client:
        with pytest.raises(LongWaitError, match=sentence):
            await client.get("https://example.com", max_attempts=max_attempts)

    assert delays == []
    assert len(transport.requests) == 1


@pytest.mark.asyncio
async def test_a_long_wait_after_a_short_one_stops_the_request() -> None:
    waits = iter(["2", "60"])
    transport = RecordingTransport(
        lambda request: httpx.Response(429, headers={"Retry-After": next(waits)})
    )
    delays: list[float] = []

    async def sleep(delay: float) -> None:
        delays.append(delay)

    async with client_with(transport, (PUBLIC_IP,), sleeper=sleep) as client:
        with pytest.raises(LongWaitError, match="asks to wait 60 s"):
            await client.get("https://example.com")

    assert delays == [2.0]
    assert len(transport.requests) == 2


@pytest.mark.asyncio
async def test_connection_errors_are_retried_before_a_success() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if len(transport.requests) < 3:
            raise httpx.ConnectError("offline")
        return httpx.Response(200)

    transport = RecordingTransport(handler)
    delays: list[float] = []

    async def sleep(delay: float) -> None:
        delays.append(delay)

    async with client_with(transport, (PUBLIC_IP,), sleeper=sleep) as client:
        response = await client.get("https://example.com")

    assert response.status_code == 200
    assert delays == [1.0, 2.0]
    assert len(transport.requests) == 3


@pytest.mark.asyncio
async def test_repeated_connection_errors_stop_the_request() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("offline")

    transport = RecordingTransport(handler)
    delays: list[float] = []

    async def sleep(delay: float) -> None:
        delays.append(delay)

    async with client_with(transport, (PUBLIC_IP,), sleeper=sleep) as client:
        with pytest.raises(RepeatedConnectionError, match="still unreachable after three attempts"):
            await client.get("https://example.com")

    assert delays == [1.0, 2.0]
    assert len(transport.requests) == 3


# --- A host with several addresses ---

FIRST_IPV6, SECOND_IPV6 = "2606:4700::1", "2606:4700::2"
FIRST_IPV4, SECOND_IPV4 = "93.184.216.34", "93.184.216.35"


def only_at(*answering: str, error: Exception | None = None) -> RecordingTransport:
    """A target where the connection fails at every other address."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host not in answering:
            raise httpx.ConnectError("refused") if error is None else error
        return httpx.Response(200, content=request.url.host.encode())

    return RecordingTransport(handler)


def contacted(transport: RecordingTransport) -> list[str]:
    return [request.url.host for request in transport.requests]


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [None, httpx.ConnectTimeout("no answer")])
@pytest.mark.parametrize("addresses", [("::1", "127.0.0.1"), ("127.0.0.1", "::1")])
async def test_the_next_address_is_tried_then_the_one_that_answered_is_kept(
    addresses: tuple[str, str], error: Exception | None
) -> None:
    transport = only_at(addresses[1], error=error)

    async with client_with(transport, addresses, allow_private=True) as client:
        for _ in range(3):
            response = await client.get("http://localhost:8080/page")
            assert response.status_code == 200

    assert contacted(transport) == [*addresses, addresses[1], addresses[1]]
    assert {request.headers["host"] for request in transport.requests} == {"localhost:8080"}


@pytest.mark.asyncio
async def test_only_one_ipv6_and_one_ipv4_address_are_tried() -> None:
    transport = only_at()
    addresses = (FIRST_IPV4, SECOND_IPV4, FIRST_IPV6, SECOND_IPV6)

    async with client_with(transport, addresses) as client:
        with pytest.raises(RepeatedConnectionError):
            await client.get("https://example.com", max_attempts=1)

    assert contacted(transport) == [FIRST_IPV4, FIRST_IPV6]


@pytest.mark.asyncio
async def test_an_address_that_answers_is_not_left_for_another_one() -> None:
    transport = only_at(FIRST_IPV6, FIRST_IPV4)

    async with client_with(transport, (FIRST_IPV6, FIRST_IPV4)) as client:
        await client.get("https://example.com")

    assert contacted(transport) == [FIRST_IPV6]


@pytest.mark.asyncio
async def test_a_failure_after_the_connection_does_not_try_another_address() -> None:
    transport = only_at(error=httpx.ReadTimeout("silent"))

    async with client_with(transport, (FIRST_IPV6, FIRST_IPV4)) as client:
        with pytest.raises(httpx.ReadTimeout):
            await client.get("https://example.com")

    assert contacted(transport) == [FIRST_IPV6]


@pytest.mark.asyncio
async def test_an_address_that_accepts_the_connection_is_kept_after_another_failure() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "::1":
            raise httpx.ConnectError("refused")
        if request.url.path == "/slow":
            raise httpx.ReadTimeout("silent")
        return httpx.Response(200)

    transport = RecordingTransport(handler)

    async with client_with(transport, ("::1", "127.0.0.1"), allow_private=True) as client:
        with pytest.raises(httpx.ReadTimeout):
            await client.get("http://localhost/slow")
        await client.get("http://localhost/page")

    assert contacted(transport) == ["::1", "127.0.0.1", "127.0.0.1"]


@pytest.mark.asyncio
@pytest.mark.parametrize("forbidden", ["127.0.0.1", "169.254.169.254", "fd00:ec2::254"])
@pytest.mark.parametrize("last", [True, False])
async def test_every_address_is_validated_before_the_first_connection(
    forbidden: str, last: bool
) -> None:
    transport = only_at(FIRST_IPV4)
    addresses = (FIRST_IPV4, FIRST_IPV6, forbidden) if last else (forbidden, FIRST_IPV4)

    async with client_with(transport, addresses) as client:
        with pytest.raises(NonPublicAddressError):
            await client.get("https://example.com")

    assert contacted(transport) == []


@pytest.mark.asyncio
async def test_the_address_that_answered_is_not_used_once_it_left_the_host() -> None:
    transport = only_at(FIRST_IPV4, SECOND_IPV4)

    async with client_with(transport, (FIRST_IPV4,), (SECOND_IPV4,)) as client:
        await client.get("https://example.com")
        await client.get("https://example.com")

    assert contacted(transport) == [FIRST_IPV4, SECOND_IPV4]


@pytest.mark.asyncio
async def test_every_address_is_tried_again_once_the_one_that_answered_no_longer_does() -> None:
    answering = [FIRST_IPV4]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host not in answering:
            raise httpx.ConnectError("refused")
        return httpx.Response(200)

    transport = RecordingTransport(handler)

    async with client_with(transport, (FIRST_IPV6, FIRST_IPV4), sleeper=no_sleep) as client:
        await client.get("https://example.com")
        answering[:] = [FIRST_IPV6]
        await client.get("https://example.com")

    first, second = [FIRST_IPV6, FIRST_IPV4], [FIRST_IPV4, FIRST_IPV6]
    assert contacted(transport) == first + second


@pytest.mark.asyncio
async def test_scan_deadline_is_shared_across_requests() -> None:
    now = [0.0]
    transport = RecordingTransport(lambda request: httpx.Response(200))

    async with client_with(transport, (PUBLIC_IP,), clock=lambda: now[0]) as client:
        await client.get("https://example.com")
        now[0] = 301.0
        with pytest.raises(TimeoutError, match="maximum scan duration is exceeded"):
            await client.get("https://example.com")

    assert len(transport.requests) == 1


@pytest.mark.asyncio
async def test_the_work_between_two_requests_can_check_the_scan_deadline() -> None:
    now = [0.0]
    transport = RecordingTransport(lambda request: httpx.Response(200))

    async with client_with(transport, (PUBLIC_IP,), clock=lambda: now[0]) as client:
        now[0] = 299.0
        client.check_scan_time()
        now[0] = 300.0
        with pytest.raises(TimeoutError, match="maximum scan duration is exceeded"):
            client.check_scan_time()


@pytest.mark.asyncio
async def test_a_single_attempt_forbids_retrying_a_throttled_response() -> None:
    transport = RecordingTransport(lambda request: httpx.Response(503))
    delays: list[float] = []

    async def sleep(delay: float) -> None:
        delays.append(delay)

    async with client_with(transport, (PUBLIC_IP,), sleeper=sleep) as client:
        with pytest.raises(
            RepeatedThrottleError, match=r"rate limiting \(429/503\): no further attempt"
        ):
            await client.get("https://example.com", max_attempts=1)

    assert delays == []
    assert len(transport.requests) == 1


@pytest.mark.asyncio
async def test_a_single_attempt_forbids_retrying_a_failed_connection() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refusée")

    transport = RecordingTransport(refuse)

    async with client_with(transport, (PUBLIC_IP,)) as client:
        with pytest.raises(RepeatedConnectionError, match="unreachable: no further attempt"):
            await client.head("https://example.com", max_attempts=1)

    assert len(transport.requests) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "address",
    [
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "fe80::1",
        "255.255.255.255",
        "240.0.0.1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",  # Teredo (RFC 4380)
    ],
)
async def test_allow_private_never_unlocks_always_blocked_ranges(address: str) -> None:
    transport = RecordingTransport(lambda request: httpx.Response(200))
    async with client_with(transport, (address,), allow_private=True) as client:
        with pytest.raises(NonPublicAddressError, match="--allow-private does not"):
            await client.get("https://example.com")

    assert transport.requests == []


# --- The cookies of the target: Python warns when it cannot read one ---------------------------


def unreadable_cookie(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, headers={"Set-Cookie": "sid=v; Max-Age"})


@pytest.mark.asyncio
async def test_the_cookie_warning_is_hidden_for_the_target_only() -> None:
    transport = RecordingTransport(unreadable_cookie)
    with pytest.warns(UserWarning) as caught:
        async with (
            client_with(transport, (PUBLIC_IP,)) as client,
            httpx.AsyncClient(transport=transport) as other,
        ):
            await client.get("https://example.com/")
            assert not caught.list
            await other.get("https://example.com/")

    assert [str(item.message).splitlines()[0] for item in caught] == ["http.cookiejar bug!"]


@pytest.mark.asyncio
async def test_another_warning_stays_visible_while_the_cookies_are_read(monkeypatch) -> None:
    original = CookieJar.make_cookies

    def make_cookies(jar: CookieJar, response, request):
        for module in ("http", "http.client", "http.cookiejar.other"):
            warnings.warn_explicit(module, UserWarning, "file.py", 1, module=module)
        return original(jar, response, request)

    monkeypatch.setattr(CookieJar, "make_cookies", make_cookies)
    with pytest.warns(UserWarning) as caught:
        async with client_with(RecordingTransport(unreadable_cookie), (PUBLIC_IP,)) as client:
            await client.get("https://example.com/")

    assert [str(item.message) for item in caught] == [
        "http",
        "http.client",
        "http.cookiejar.other",
    ]


@pytest.mark.asyncio
async def test_the_cookies_of_the_target_are_sent_back_to_it() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Set-Cookie": "sid=v; Path=/; Secure"})

    transport = RecordingTransport(handler)
    async with client_with(transport, (PUBLIC_IP,)) as client:
        await client.get("https://example.com/")
        await client.get("https://example.com/next")

    assert [item.headers.get("Cookie") for item in transport.requests] == [None, "sid=v"]


@pytest.mark.asyncio
@pytest.mark.parametrize("encoding", ["utf-8", "iso-8859-1"])
@pytest.mark.parametrize("cookie", ["ville=Orl\u00e9ans", "pr\u00e9nom=a", "\u00e9=\u00e9; Path=/"])
async def test_a_cookie_that_is_not_in_ascii_is_not_sent_back(cookie: str, encoding: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        cookies = [cookie.encode(encoding), b"sid=v"]
        return httpx.Response(200, headers=[(b"Set-Cookie", item) for item in cookies])

    transport = RecordingTransport(handler)
    async with client_with(transport, (PUBLIC_IP,)) as client:
        await client.get("https://example.com/")
        await client.get("https://example.com/next")

    assert [item.headers.get("Cookie") for item in transport.requests] == [None, "sid=v"]


@pytest.mark.asyncio
async def test_the_old_value_of_a_cookie_is_not_sent_back_either() -> None:
    values = iter(["Nancy", "Orl\u00e9ans", "Nantes", "Paris"])

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers=[(b"Set-Cookie", f"ville={next(values)}".encode())])

    transport = RecordingTransport(handler)
    async with client_with(transport, (PUBLIC_IP,)) as client:
        for _ in range(4):
            await client.get("https://example.com/")

    assert [item.headers.get("Cookie") for item in transport.requests] == [
        None,
        "ville=Nancy",
        None,
        "ville=Nantes",
    ]
