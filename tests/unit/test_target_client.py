import asyncio
import time
import warnings
from collections.abc import AsyncIterator, Awaitable, Callable
from http.cookiejar import CookieJar

import httpx
import pytest

from patchwork.config import ScanLimits
from patchwork.safety.client import TargetClient
from patchwork.safety.errors import (
    InvalidTargetError,
    NonPublicAddressError,
    RedirectPolicyError,
    RepeatedConnectionError,
    RepeatedThrottleError,
    ResponseTooLargeError,
    UnsupportedMethodError,
)
from patchwork.safety.policy import TargetPolicy
from patchwork.safety.transport import PinnedTargetTransport
from tests.fakes import FakeResolver, RecordingTransport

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
        ("60", 10.0),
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


EXTREME_WAITS = {
    "number too large for a float": ("9" * 400, 10.0),
    "number too large for an integer": ("9" * 5000, 10.0),
    "time zone too far east": ("Sat, 05 Dec 2026 12:00:00 +99999999999999999", 1.0),
    "time zone too far west": ("Sat, 05 Dec 2026 12:00:00 -99999999999999", 1.0),
}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("retry_after", "expected_delay"), EXTREME_WAITS.values(), ids=EXTREME_WAITS
)
async def test_an_extreme_retry_after_is_bounded_or_ignored(
    retry_after: str, expected_delay: float
) -> None:
    answers = iter([httpx.Response(429, headers={"Retry-After": retry_after}), httpx.Response(200)])
    delays: list[float] = []

    async def sleep(delay: float) -> None:
        delays.append(delay)

    transport = RecordingTransport(lambda request: next(answers))
    async with client_with(transport, (PUBLIC_IP,), sleeper=sleep) as client:
        response = await client.get("https://example.com")

    assert response.status_code == 200
    assert delays == [expected_delay]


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
