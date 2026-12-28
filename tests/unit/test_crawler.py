import asyncio
import gzip
from collections import Counter
from collections.abc import AsyncIterator, Callable
from urllib.parse import urljoin
from urllib.robotparser import RobotFileParser, RuleLine

import httpx
import pytest

from patchwork.addresses import MAX_ADDRESS_LENGTH
from patchwork.config import ScanLimits
from patchwork.fingerprint.common import ALWAYS_ANALYZED
from patchwork.fingerprint.engine import FingerprintEngine
from patchwork.recon.crawler import BoundedCrawler, CrawlError, CrawlResult
from patchwork.recon.html_parser import ObservationHTMLParser, parse_html
from patchwork.safety.client import TargetClient
from patchwork.safety.errors import (
    InvalidTargetError,
    NonPublicAddressError,
    RepeatedConnectionError,
    RepeatedThrottleError,
    ResponseTooLargeError,
    TargetSafetyError,
)
from patchwork.safety.policy import HostResolver
from tests.fakes import FakeResolver, RecordingTransport

PUBLIC_IP = "93.184.216.34"


def response(content: str, status: int = 200) -> httpx.Response:
    return httpx.Response(
        status,
        headers={"Content-Type": "text/html; charset=utf-8"},
        content=content.encode(),
    )


async def crawl(
    handler,
    start_url: str = "https://example.com/",
    **limits,
) -> tuple[tuple[str, ...], list[httpx.Request]]:
    transport = RecordingTransport(handler)
    async with TargetClient(
        limits=ScanLimits(requests_per_second=10, **limits),
        resolver=FakeResolver((PUBLIC_IP,)),
        transport=transport,
    ) as client:
        result = await BoundedCrawler(client).crawl(start_url)
    return tuple(item.http.url for item in result.observations), transport.requests


@pytest.mark.asyncio
async def test_crawler_respects_depth_same_origin_robots_and_duplicate_links() -> None:
    pages = {
        "/robots.txt": response("User-agent: *\nDisallow: /private"),
        "/": response(
            '<a href="/a">A</a><a href="/a#fragment">A encore</a>'
            '<a href="/private">Privé</a><a href="https://other.test/">Externe</a>'
        ),
        "/a": response('<a href="/b">B</a>'),
        "/b": response('<a href="/deep">Profond</a>'),
        "/deep": response("Trop profond"),
    }

    urls, requests = await crawl(lambda request: pages[request.url.path], max_depth=2)

    assert urls == ("https://example.com/", "https://example.com/a", "https://example.com/b")
    assert [request.url.path for request in requests] == ["/robots.txt", "/", "/a", "/b"]


@pytest.mark.asyncio
async def test_crawler_counts_pages_but_not_robots_toward_max_pages() -> None:
    pages = {
        "/robots.txt": response(""),
        "/": response('<a href="/a">A</a><a href="/b">B</a>'),
        "/a": response("A"),
    }

    urls, _ = await crawl(lambda request: pages[request.url.path], max_pages=2)

    assert urls == ("https://example.com/", "https://example.com/a")


@pytest.mark.asyncio
async def test_forbidden_robots_file_stops_the_crawl() -> None:
    urls, requests = await crawl(lambda request: response("Interdit", status=403))

    assert urls == ()
    assert len(requests) == 1


@pytest.mark.asyncio
async def test_missing_robots_file_allows_the_crawl() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return response("Absent", status=404)
        return response("Accueil")

    urls, _ = await crawl(handler)

    assert urls == ("https://example.com/",)


@pytest.mark.asyncio
async def test_invalid_and_non_http_links_are_ignored() -> None:
    pages = {
        "/robots.txt": response(""),
        "/": response(
            '<a href="mailto:lab@example.com">Mail</a><a href="javascript:alert(1)">JS</a>'
            '<a href="https://user:password@example.com/private">Identifiants</a>'
            '<a name="without-href">Aucun lien</a>'
            '<a href="https://example.com:65536/">Port</a>'
        ),
    }

    urls, _ = await crawl(lambda request: pages[request.url.path])

    assert urls == ("https://example.com/",)


# --- Erreurs propres à une page : seule cette branche du crawl s'arrête ------------------------


async def crawl_result(
    handler,
    start_url: str = "https://example.com/",
    **limits,
) -> tuple[CrawlResult, list[httpx.Request]]:
    transport = RecordingTransport(handler)

    async def no_sleep(seconds: float) -> None:
        return None

    async with TargetClient(
        limits=ScanLimits(requests_per_second=10, **limits),
        resolver=FakeResolver((PUBLIC_IP,)),
        transport=transport,
        sleeper=no_sleep,
    ) as client:
        result = await BoundedCrawler(client).crawl(start_url)
    return result, transport.requests


SITE_LINKS = '<a href="/a">A</a><a href="/bad">Mauvaise page</a><a href="/b">B</a>'


@pytest.mark.asyncio
async def test_cross_origin_redirect_stops_only_that_branch_and_is_reported() -> None:
    pages = {
        "/robots.txt": response(""),
        "/": response(SITE_LINKS),
        "/a": response("A"),
        "/b": response("B"),
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/bad":
            return httpx.Response(302, headers={"Location": "https://other.test/stolen"})
        return pages[request.url.path]

    result, requests = await crawl_result(handler)

    assert [item.http.url for item in result.observations] == [
        "https://example.com/",
        "https://example.com/a",
        "https://example.com/b",
    ]
    assert [(error.url, error.fatal) for error in result.errors] == [
        ("https://example.com/bad", False)
    ]
    assert result.errors[0].message == (
        "The page redirects to another origin, which Patchwork does not follow."
    )
    assert not result.interrupted
    # La destination est refusée, jamais suivie ni contactée.
    assert {request.headers["host"] for request in requests} == {"example.com"}


@pytest.mark.asyncio
async def test_redirect_to_a_non_public_address_is_refused_and_does_not_stop_the_crawl() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/bad":
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest"})
        return {"/robots.txt": response(""), "/": response(SITE_LINKS)}.get(
            request.url.path, response("page")
        )

    result, requests = await crawl_result(handler)

    assert len(result.observations) == 3
    assert [error.url for error in result.errors] == ["https://example.com/bad"]
    assert {request.headers["host"] for request in requests} == {"example.com"}


@pytest.mark.asyncio
async def test_response_too_large_stops_only_that_branch() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/bad":
            return response("x" * 2_000)
        return {"/robots.txt": response(""), "/": response(SITE_LINKS)}.get(
            request.url.path, response("page")
        )

    result, _ = await crawl_result(handler, max_response_bytes=1_000)

    # La page racine (petite) et les pages voisines sont conservées.
    assert [item.http.url for item in result.observations] == [
        "https://example.com/",
        "https://example.com/a",
        "https://example.com/b",
    ]
    assert [error.url for error in result.errors] == ["https://example.com/bad"]
    assert "The response exceeds the maximum allowed size." in result.errors[0].message
    assert not result.interrupted


@pytest.mark.asyncio
async def test_a_failing_page_does_not_hide_its_siblings_found_later() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/bad":
            return httpx.Response(302, headers={"Location": "https://other.test/"})
        return {
            "/robots.txt": response(""),
            "/": response('<a href="/bad">x</a><a href="/a">A</a>'),
            "/a": response('<a href="/deeper">D</a>'),
            "/deeper": response("D"),
        }[request.url.path]

    result, _ = await crawl_result(handler, max_depth=2)

    assert [item.http.url for item in result.observations] == [
        "https://example.com/",
        "https://example.com/a",
        "https://example.com/deeper",
    ]


@pytest.mark.asyncio
async def test_redirect_loop_and_transport_errors_are_page_errors() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/loop":
            return httpx.Response(302, headers={"Location": "/loop"})
        if request.url.path == "/reset":
            raise httpx.ReadError("connexion réinitialisée")
        return {
            "/robots.txt": response(""),
            "/": response('<a href="/loop">l</a><a href="/reset">r</a><a href="/ok">ok</a>'),
        }.get(request.url.path, response("ok"))

    result, _ = await crawl_result(handler)

    assert [item.http.url for item in result.observations] == [
        "https://example.com/",
        "https://example.com/ok",
    ]
    assert {error.url for error in result.errors} == {
        "https://example.com/loop",
        "https://example.com/reset",
    }
    assert all(not error.fatal for error in result.errors)
    reset = next(error for error in result.errors if error.url.endswith("/reset"))
    assert "ReadError" in reset.message


@pytest.mark.asyncio
async def test_a_failing_page_is_reported_once() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/bad":
            return httpx.Response(302, headers={"Location": "https://other.test/"})
        return {
            "/robots.txt": response(""),
            "/": response('<a href="/bad">1</a><a href="/bad#x">2</a><a href="/bad">3</a>'),
        }[request.url.path]

    result, requests = await crawl_result(handler)

    assert len(result.errors) == 1
    assert [request.url.path for request in requests].count("/bad") == 1


# --- Erreurs qui concernent le scan : le crawl s'arrête mais conserve ses observations --------


@pytest.mark.asyncio
async def test_unreachable_target_mid_crawl_stops_the_crawl_and_keeps_observations() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/bad":
            raise httpx.ConnectError("coupé")
        return {
            "/robots.txt": response(""),
            "/": response(SITE_LINKS),
            "/a": response("A"),
        }.get(request.url.path, response("B"))

    result, requests = await crawl_result(handler)

    assert [item.http.url for item in result.observations] == [
        "https://example.com/",
        "https://example.com/a",
    ]
    assert result.interrupted
    assert [(error.url, error.fatal) for error in result.errors] == [
        ("https://example.com/bad", True)
    ]
    assert "The target is still unreachable after three attempts." in result.errors[0].message
    # /b n'est pas contactée : on n'insiste pas auprès d'une cible qui ne répond plus.
    assert "/b" not in [request.url.path for request in requests]


@pytest.mark.asyncio
async def test_repeated_throttling_mid_crawl_stops_the_crawl_and_keeps_observations() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/bad":
            return httpx.Response(429)
        return {"/robots.txt": response(""), "/": response(SITE_LINKS)}.get(
            request.url.path, response("page")
        )

    result, requests = await crawl_result(handler)

    assert [item.http.url for item in result.observations] == [
        "https://example.com/",
        "https://example.com/a",
    ]
    assert result.interrupted
    assert "429" in result.errors[0].message
    assert "/b" not in [request.url.path for request in requests]


@pytest.mark.asyncio
async def test_scan_deadline_mid_crawl_stops_the_crawl_and_keeps_observations() -> None:
    now = [0.0]
    transport = RecordingTransport(
        lambda request: {
            "/robots.txt": response(""),
            "/": response(SITE_LINKS),
        }.get(request.url.path, response("page"))
    )

    async with TargetClient(
        limits=ScanLimits(requests_per_second=10, scan_duration_seconds=10),
        resolver=FakeResolver((PUBLIC_IP,)),
        transport=transport,
        clock=lambda: now[0],
    ) as client:
        crawler = BoundedCrawler(client)
        original_collect = crawler._collector.collect

        async def collect(url: str):
            if url.endswith("/a"):
                now[0] = 11.0  # la durée maximale du scan est dépassée avant cette page
            return await original_collect(url)

        crawler._collector.collect = collect  # type: ignore[method-assign]
        result = await crawler.crawl("https://example.com/")

    assert [item.http.url for item in result.observations] == ["https://example.com/"]
    assert result.interrupted
    assert result.errors[0].url == "https://example.com/a"


# --- Page racine : comportement défini et cohérent ---------------------------------------------


@pytest.mark.asyncio
async def test_root_cross_origin_redirect_is_reported_without_any_page() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return response("")
        return httpx.Response(302, headers={"Location": "https://other.test/"})

    result, requests = await crawl_result(handler)

    assert page_requests(requests) == ["/"]
    assert result.observations == () and not result.interrupted
    assert [error.url for error in result.errors] == ["https://example.com/"]
    assert "scan https://other.test instead." in result.errors[0].message


@pytest.mark.asyncio
async def test_root_too_large_fails_the_scan() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return response("" if request.url.path == "/robots.txt" else "x" * 2_000)

    with pytest.raises(ResponseTooLargeError):
        await crawl_result(handler, max_response_bytes=1_000)


@pytest.mark.asyncio
async def test_root_unreachable_or_throttled_fails_the_scan() -> None:
    def unreachable(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return response("")
        raise httpx.ConnectError("coupé")

    def throttled(request: httpx.Request) -> httpx.Response:
        return response("", 200) if request.url.path == "/robots.txt" else httpx.Response(503)

    with pytest.raises(RepeatedConnectionError):
        await crawl_result(unreachable)
    with pytest.raises(RepeatedThrottleError):
        await crawl_result(throttled)


@pytest.mark.asyncio
async def test_root_transport_error_fails_the_scan() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return response("")
        raise httpx.ReadError("réinitialisée")

    with pytest.raises(httpx.ReadError):
        await crawl_result(handler)


@pytest.mark.asyncio
@pytest.mark.parametrize("start_url", ["http://example.com", "https://example.com:443"])
async def test_root_without_trailing_slash_is_fetched_once(start_url: str) -> None:
    pages = {
        "/robots.txt": response(""),
        "/": response('<a href="/">Accueil</a><a href="/a">A</a>'),
        "/a": response('<a href="/">Retour</a>'),
    }

    urls, requests = await crawl(lambda request: pages[request.url.path], start_url=start_url)

    assert [request.url.path for request in requests] == ["/robots.txt", "/", "/a"]
    assert len(urls) == 2
    assert urls[0].rstrip("/") == start_url.replace(":443", "").rstrip("/")
    assert urls[1].endswith("/a")


@pytest.mark.asyncio
async def test_root_without_trailing_slash_does_not_consume_the_page_budget() -> None:
    pages = {
        "/robots.txt": response(""),
        "/": response('<a href="/">Accueil</a><a href="/a">A</a>'),
        "/a": response("A"),
    }

    urls, requests = await crawl(
        lambda request: pages[request.url.path], start_url="http://example.com", max_pages=2
    )

    assert len(urls) == 2
    assert [request.url.path for request in requests] == ["/robots.txt", "/", "/a"]


@pytest.mark.asyncio
async def test_root_with_trailing_slash_is_unchanged() -> None:
    pages = {
        "/robots.txt": response(""),
        "/": response('<a href="/">Accueil</a><a href="/a">A</a>'),
        "/a": response("A"),
    }

    urls, requests = await crawl(
        lambda request: pages[request.url.path], start_url="http://example.com/"
    )

    assert urls == ("http://example.com/", "http://example.com/a")
    assert [request.url.path for request in requests] == ["/robots.txt", "/", "/a"]


def page_requests(requests: list[httpx.Request]) -> list[str]:
    """Chemins des pages demandées, sans la requête de service robots.txt."""
    return [request.url.path for request in requests if request.url.path != "/robots.txt"]


def off_origin(request: httpx.Request) -> httpx.Response:
    return httpx.Response(302, headers={"Location": "https://other.test/"})


@pytest.mark.asyncio
async def test_pages_in_error_consume_the_request_budget() -> None:
    links = "".join(f'<a href="/p{i}">{i}</a>' for i in range(10))

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return response("")
        return response(links) if request.url.path == "/" else off_origin(request)

    result, requests = await crawl_result(handler, max_pages=3)

    assert page_requests(requests) == ["/", "/p0", "/p1"]
    assert len(result.observations) == 1
    assert len(result.errors) == 2


@pytest.mark.asyncio
async def test_mixed_success_and_errors_request_exactly_max_pages() -> None:
    links = "".join(f'<a href="/{kind}{i}">{i}</a>' for i in range(4) for kind in ("ok", "bad"))

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/robots.txt":
            return response("")
        if path == "/":
            return response(links)
        return response(path) if path.startswith("/ok") else off_origin(request)

    result, requests = await crawl_result(handler, max_pages=5)

    assert len(page_requests(requests)) == 5
    assert len(result.observations) + len(result.errors) == 5
    assert result.observations and result.errors


@pytest.mark.asyncio
async def test_pages_refused_by_robots_do_not_consume_the_budget() -> None:
    pages = {
        "/robots.txt": response("User-agent: *\nDisallow: /private"),
        "/": response(
            '<a href="/private1">x</a><a href="/private2">x</a><a href="/a">A</a><a href="/b">B</a>'
        ),
        "/a": response("A"),
        "/b": response("B"),
    }

    result, requests = await crawl_result(lambda request: pages[request.url.path], max_pages=3)

    assert page_requests(requests) == ["/", "/a", "/b"]
    assert len(result.observations) == 3


@pytest.mark.asyncio
async def test_http_error_statuses_are_observations_and_count_toward_the_budget() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return response("")
        if request.url.path == "/":
            return response("".join(f'<a href="/e{i}">{i}</a>' for i in range(6)))
        return response("erreur", status=500 if request.url.path == "/e0" else 404)

    result, requests = await crawl_result(handler, max_pages=3)

    assert page_requests(requests) == ["/", "/e0", "/e1"]
    assert [item.http.status_code for item in result.observations] == [200, 500, 404]


@pytest.mark.asyncio
async def test_all_successful_crawl_is_unchanged_by_the_request_budget() -> None:
    pages = {
        "/robots.txt": response(""),
        "/": response('<a href="/a">A</a><a href="/b">B</a>'),
        "/a": response("A"),
        "/b": response("B"),
    }

    result, requests = await crawl_result(lambda request: pages[request.url.path], max_pages=3)

    assert page_requests(requests) == ["/", "/a", "/b"]
    assert len(result.observations) == 3 and not result.errors


# --- The start page answers with an error: it is read, and the results are partial ---

PASSWORD = "the site asks for a password, and Patchwork does not log in."
MISSING = "it does not exist. Scan the address of a page that exists."
START_PAGE_ERRORS = {
    400: "this is an error. Scan a page that the site gives normally.",
    401: f"{PASSWORD} Scan a page that is open to everyone.",
    403: "the site refuses access to it. Scan a page that the site allows.",
    404: MISSING,
    410: MISSING,
    418: "this is an error. Scan a page that the site gives normally.",
    500: "the site is in error. Scan it again when it works.",
    502: "the site is in error. Scan it again when it works.",
}


@pytest.mark.asyncio
@pytest.mark.parametrize(("status", "advice"), START_PAGE_ERRORS.items(), ids=str)
async def test_a_start_page_in_error_is_read_and_makes_the_crawl_partial(
    status: int, advice: str
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return response("")
        return response('<a href="/a">A</a>', status) if request.url.path == "/" else response("A")

    result, requests = await crawl_result(handler)

    assert page_requests(requests) == ["/", "/a"]
    assert [item.http.status_code for item in result.observations] == [status, 200]
    message = f"The start page answers HTTP {status}: {advice}"
    assert result.errors == (CrawlError("https://example.com/", message, fatal=True),)
    assert result.interrupted


@pytest.mark.asyncio
async def test_the_error_of_the_start_page_is_the_one_after_its_redirects() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(302, headers={"Location": "/moved"})
        return response("", 404 if request.url.path == "/moved" else 200)

    result, _ = await crawl_result(handler)

    assert [(item.url, item.fatal) for item in result.errors] == [
        ("https://example.com/moved", True)
    ]
    assert result.errors[0].message == f"The start page answers HTTP 404: {MISSING}"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403, 404, 500])
async def test_a_linked_page_in_error_changes_nothing(status: int) -> None:
    pages = {"/robots.txt": response(""), "/": response('<a href="/a">A</a>')}

    result, _ = await crawl_result(
        lambda request: pages.get(request.url.path, response("", status))
    )

    assert [item.http.status_code for item in result.observations] == [200, status]
    assert result.errors == () and not result.interrupted


ROBOTS_LINKS = '<a href="/a">A</a><a href="/private">P</a>'


def robots_site(
    robots: Callable[[httpx.Request], httpx.Response],
) -> Callable[[httpx.Request], httpx.Response]:
    """Site dont robots.txt est géré par ``robots`` ; les autres pages répondent normalement."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return robots(request)
        return response(ROBOTS_LINKS) if request.url.path == "/" else response("page")

    return handler


def assert_everything_forbidden(result: CrawlResult, requests: list[httpx.Request]) -> None:
    assert page_requests(requests) == []
    assert result.observations == ()
    assert len(result.errors) == 1
    error = result.errors[0]
    assert error.url == "https://example.com/"
    assert error.message.startswith("crawling forbidden: ") and "robots.txt" in error.message
    assert not error.fatal
    assert not result.interrupted


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "expected"),
    [(500, "HTTP 500"), (502, "HTTP 502"), (503, "the target is rate limiting (429/503)")],
)
async def test_robots_5xx_forbids_everything_and_warns(status: int, expected: str) -> None:
    result, requests = await crawl_result(robots_site(lambda r: response("", status=status)))

    assert_everything_forbidden(result, requests)
    assert expected in result.errors[0].message


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "reason"),
    [
        (401, "the site asks for a password (HTTP 401)"),
        (403, "the site refuses access (HTTP 403)"),
    ],
)
async def test_robots_401_and_403_forbid_everything_and_say_why(status: int, reason: str) -> None:
    result, requests = await crawl_result(robots_site(lambda r: response("", status=status)))

    assert_everything_forbidden(result, requests)
    assert result.errors[0].message == (
        f"crawling forbidden: robots.txt is unreachable or inaccessible: {reason}"
    )


@pytest.mark.asyncio
async def test_robots_404_allows_everything_without_warning() -> None:
    result, requests = await crawl_result(robots_site(lambda r: response("", status=404)))

    assert page_requests(requests) == ["/", "/a", "/private"]
    assert result.errors == ()


@pytest.mark.asyncio
async def test_robots_200_rules_are_applied_without_warning() -> None:
    robots = robots_site(lambda r: response("User-agent: *\nDisallow: /private"))

    result, requests = await crawl_result(robots)

    assert page_requests(requests) == ["/", "/a"]
    assert result.errors == ()


UNREADABLE_LINES = {
    "delay that is not a number": "Crawl-delay: \u00b2",
    "delay of thousands of digits": "Crawl-delay: " + "9" * 5000,
    "other writing of the name": " CRAWL-DELAY : \u00b2 # comment",
    "rate that is not a number": "Request-rate: \u00b2/1",
    "rate of thousands of digits": "Request-rate: 1/" + "9" * 5000,
    "refused address": "Disallow: http://[",
    "allowed address": "Allow: http://[",
}


@pytest.mark.asyncio
@pytest.mark.parametrize("line", UNREADABLE_LINES.values(), ids=UNREADABLE_LINES)
@pytest.mark.parametrize("place", ["before the rule", "after the rule"])
async def test_an_unreadable_line_of_robots_is_ignored_alone(line: str, place: str) -> None:
    rules = [line, "Disallow: /private"]
    lines = ["User-agent: *", *(rules if place == "before the rule" else reversed(rules))]

    result, requests = await crawl_result(robots_site(lambda r: response("\n".join(lines))))

    assert page_requests(requests) == ["/", "/a"]
    assert result.errors == ()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "rule",
    ["http://[", "/" + "a" * MAX_ADDRESS_LENGTH, "//" + "\u00e9" * 254],
    ids=["unreadable", "too long", "name of a host that is too long"],
)
async def test_an_ignored_rule_of_robots_still_ends_a_list_of_agents(monkeypatch, rule) -> None:
    read = []

    def rule_line(path: str, allowance: bool) -> RuleLine:
        read.append(path)
        return RuleLine(path, allowance)

    monkeypatch.setattr("urllib.robotparser.RuleLine", rule_line)
    lines = ["User-agent: *", f"Disallow: {rule}", "User-agent: other", "Disallow: /"]

    _, requests = await crawl_result(robots_site(lambda r: response("\n".join(lines))))

    assert page_requests(requests) == ["/", "/a", "/private"]
    assert rule == "http://[" or rule not in read


LONG_PATH = "/private/" + "a" * 3000


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "rule",
    [
        LONG_PATH + " " * 9000,
        LONG_PATH + "#" + "a" * 9000,
        "/private/" + "%61" * 3000,
        "/" + "a" * (MAX_ADDRESS_LENGTH - 1) + f"\nDisallow: {LONG_PATH}",
    ],
    ids=["spaces", "comment", "escaped characters", "after the longest rule"],
)
async def test_a_rule_of_robots_is_measured_as_it_is_applied(rule: str) -> None:
    pages = {
        "/robots.txt": response(f"User-agent: *\nDisallow: {rule}"),
        "/": linked(LONG_PATH, "/a"),
    }

    result, requests = await crawl_result(lambda r: pages.get(r.url.path, response("")))

    assert page_requests(requests) == ["/", "/a"]
    assert result.errors == ()


@pytest.mark.asyncio
async def test_a_crawl_delay_does_not_end_a_group_of_agents() -> None:
    # RFC 9309, section 2.2.4: a record that is not in the RFC never ends a group.
    lines = ["User-agent: *", "Crawl-delay: 5", "User-agent: other", "Disallow: /private"]

    _, requests = await crawl_result(robots_site(lambda r: response("\n".join(lines))))

    assert page_requests(requests) == ["/", "/a"]


@pytest.mark.asyncio
async def test_robots_that_refuses_the_root_is_reported() -> None:
    result, requests = await crawl_result(
        robots_site(lambda r: response("User-agent: *\nDisallow: /"))
    )

    assert_everything_forbidden(result, requests)


@pytest.mark.asyncio
async def test_robots_transport_error_forbids_everything_without_failing_the_scan() -> None:
    def broken(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadError("connexion réinitialisée")

    result, requests = await crawl_result(robots_site(broken))

    assert_everything_forbidden(result, requests)
    assert "ReadError" in result.errors[0].message


@pytest.mark.asyncio
async def test_oversized_robots_forbids_everything_without_failing_the_scan() -> None:
    result, requests = await crawl_result(
        robots_site(lambda r: response("#" * 5000)), max_response_bytes=1024
    )

    assert_everything_forbidden(result, requests)


@pytest.mark.asyncio
async def test_same_origin_redirect_of_robots_applies_the_final_rules() -> None:
    def redirect(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(301, headers={"Location": "/rules.txt"})
        return response("User-agent: *\nDisallow: /private")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path in {"/robots.txt", "/rules.txt"}:
            return redirect(request)
        return response(ROBOTS_LINKS) if request.url.path == "/" else response("page")

    result, requests = await crawl_result(handler)

    pages = [path for path in page_requests(requests) if path != "/rules.txt"]
    assert pages == ["/", "/a"]
    assert result.errors == ()


@pytest.mark.asyncio
async def test_cross_origin_redirect_of_robots_forbids_everything() -> None:
    result, requests = await crawl_result(robots_site(off_origin))

    assert_everything_forbidden(result, requests)


@pytest.mark.asyncio
async def test_redirect_of_robots_to_a_server_error_forbids_everything() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(302, headers={"Location": "/broken"})
        if request.url.path == "/broken":
            return response("", status=500)
        return response(ROBOTS_LINKS) if request.url.path == "/" else response("page")

    result, requests = await crawl_result(handler)

    assert [path for path in page_requests(requests) if path != "/broken"] == []
    assert result.observations == ()
    assert len(result.errors) == 1 and "500" in result.errors[0].message


@pytest.mark.asyncio
async def test_unreachable_target_while_loading_robots_still_fails_the_scan() -> None:
    def refused(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refusée")

    with pytest.raises(RepeatedConnectionError):
        await crawl_result(robots_site(refused))


class UnresolvableResolver(HostResolver):
    async def resolve(self, host: str, port: int) -> tuple[str, ...]:
        raise InvalidTargetError(f"Cannot resolve the host {host!r}.")


async def crawl_with_resolver(resolver: HostResolver) -> list[httpx.Request]:
    """Lance un crawl dont la première requête (robots.txt) déclenche la résolution DNS."""
    transport = RecordingTransport(lambda request: response("page"))
    async with TargetClient(
        limits=ScanLimits(requests_per_second=10),
        resolver=resolver,
        transport=transport,
    ) as client:
        try:
            await BoundedCrawler(client).crawl("https://example.com/")
        finally:
            requests = transport.requests
    assert page_requests(requests) == []
    return requests


@pytest.mark.asyncio
async def test_unresolvable_host_while_loading_robots_fails_the_scan() -> None:
    with pytest.raises(InvalidTargetError, match="Cannot resolve the host"):
        await crawl_with_resolver(UnresolvableResolver())


@pytest.mark.asyncio
async def test_non_public_address_while_loading_robots_fails_the_scan() -> None:
    with pytest.raises(NonPublicAddressError):
        await crawl_with_resolver(FakeResolver(("10.0.0.5",)))


# --- Responses that are refused: a page, robots.txt, the first page ---


def compressed_twice(request: httpx.Request) -> httpx.Response:
    async def body() -> AsyncIterator[bytes]:
        yield gzip.compress(gzip.compress(b"page"))

    return httpx.Response(200, headers={"Content-Encoding": "gzip, gzip"}, content=body())


def brotli(request: httpx.Request) -> httpx.Response:
    """A compression that nobody asked for. The bytes would be readable."""

    async def body() -> AsyncIterator[bytes]:
        yield b"User-agent: *\nDisallow:\n"

    return httpx.Response(200, headers={"Content-Encoding": "br"}, content=body())


def endless(request: httpx.Request) -> httpx.Response:
    async def body() -> AsyncIterator[bytes]:
        while True:
            yield b"a"
            await asyncio.sleep(0.01)

    return httpx.Response(200, content=body())


TWICE = "The response is compressed more than once"
TOO_SLOW = "The response was not complete after 1 s."
BROTLI = "The response is compressed with br, which Patchwork does not read."
REFUSED = {
    "compressed twice": (compressed_twice, TWICE),
    "another compression": (brotli, BROTLI),
    "too slow": (endless, TOO_SLOW),
}
each_refused = pytest.mark.parametrize(("answer", "message"), REFUSED.values(), ids=REFUSED)


@pytest.fixture
def short_requests(monkeypatch) -> None:
    # Short, but far more than the other requests of these tests need, even on a busy computer.
    monkeypatch.setattr("patchwork.safety.client.REQUEST_DURATION_SECONDS", 1)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("answer", "message", "partial"),
    [(compressed_twice, TWICE, True), (brotli, BROTLI, True), (endless, TOO_SLOW, False)],
    ids=REFUSED,
)
async def test_a_refused_page_stops_only_that_branch(
    short_requests, answer, message, partial
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/bad":
            return answer(request)
        return response(SITE_LINKS) if request.url.path == "/" else response("")

    result, requests = await crawl_result(handler)

    assert page_requests(requests) == ["/", "/a", "/bad", "/b"]  # requested only once
    assert [(item.url, item.fatal) for item in result.errors] == [
        ("https://example.com/bad", partial)
    ]
    assert result.errors[0].message.startswith(message)
    assert result.interrupted is partial


@pytest.mark.asyncio
@each_refused
async def test_a_refused_robots_file_forbids_everything(short_requests, answer, message) -> None:
    result, requests = await crawl_result(robots_site(answer))

    assert_everything_forbidden(result, requests)
    assert message in result.errors[0].message


@pytest.mark.asyncio
@each_refused
async def test_a_refused_first_page_fails_the_scan(short_requests, answer, message) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return answer(request) if request.url.path == "/" else response("")

    with pytest.raises(TargetSafetyError) as caught:
        await crawl_result(handler)

    assert str(caught.value).startswith(message)


# --- Compressed data that stops before its end ---


def cut(content: str, status: int = 200) -> httpx.Response:
    async def body() -> AsyncIterator[bytes]:
        yield gzip.compress(content.encode())[:-8]  # the text is whole, its checksum is missing

    return httpx.Response(status, headers={"Content-Encoding": "gzip"}, content=body())


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/", "/a"], ids=["start page", "linked page"])
async def test_a_page_that_is_cut_is_analyzed_and_makes_the_crawl_partial(path: str) -> None:
    content = f'{SITE_LINKS}<script src="/jquery-3.6.0.js"></script>'

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return response("")
        return cut(content) if request.url.path == path else response(SITE_LINKS)

    result, requests = await crawl_result(handler)
    found = {item.name for page in result.observations for item in page.components or ()}

    assert page_requests(requests) == ["/", "/a", "/bad", "/b"] and found == {"jquery"}
    message = "This page was only partly read: its compressed data stops before the end."
    assert result.errors == (CrawlError(f"https://example.com{path}", message, fatal=True),)
    assert result.interrupted


@pytest.mark.asyncio
async def test_rules_of_robots_that_are_cut_forbid_everything() -> None:
    result, requests = await crawl_result(robots_site(lambda r: cut("User-agent: *\nDisallow:")))

    assert_everything_forbidden(result, requests)
    assert result.errors[0].message.endswith(": its compressed data stops before the end")


@pytest.mark.asyncio
async def test_the_page_of_a_missing_robots_file_can_be_cut() -> None:
    result, requests = await crawl_result(robots_site(lambda r: cut("not found", status=404)))

    assert page_requests(requests) == ["/", "/a", "/private"] and result.errors == ()


@pytest.mark.asyncio
async def test_an_empty_page_that_says_it_is_compressed_is_whole() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return response("")
        return httpx.Response(
            200, headers={"Content-Encoding": "gzip"}, stream=httpx.ByteStream(b"")
        )

    result, _ = await crawl_result(handler)

    assert len(result.observations) == 1 and result.errors == ()


def busy(request: httpx.Request) -> httpx.Response:
    return httpx.Response(429, headers={"Retry-After": "60"})


@pytest.mark.asyncio
async def test_a_long_wait_stops_the_crawl_and_keeps_the_observations() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/bad":
            return busy(request)
        return response(SITE_LINKS) if request.url.path == "/" else response("")

    result, requests = await crawl_result(handler)

    assert page_requests(requests) == ["/", "/a", "/bad"]
    assert len(result.observations) == 2 and result.interrupted
    assert "asks to wait 60 s" in result.errors[0].message


@pytest.mark.asyncio
async def test_a_long_wait_for_robots_forbids_everything_and_gives_the_wait() -> None:
    result, requests = await crawl_result(robots_site(busy))

    assert_everything_forbidden(result, requests)
    assert "asks to wait 60 s" in result.errors[0].message
    assert len(requests) == 1


# --- Links: only the first ones of a page are followed ---


def linked(*paths: str) -> httpx.Response:
    return response("".join(f'<a href="{path}">link</a>' for path in paths))


@pytest.fixture
def three_links(monkeypatch) -> None:
    monkeypatch.setattr("patchwork.recon.html_parser.MAX_LINKS_PER_PAGE", 3)


@pytest.mark.asyncio
async def test_ignored_links_make_the_crawl_partial_if_pages_are_left(three_links) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return response("User-agent: *\nDisallow: /b")
        return linked("/a", "/b", "/c", "/d") if request.url.path == "/" else response("")

    result, requests = await crawl_result(handler, max_pages=4)

    assert page_requests(requests) == ["/", "/a", "/c"]
    assert result.interrupted
    assert [(item.url, item.message) for item in result.errors] == [
        (
            "https://example.com/",
            "This page has more than 5000 different links: the next ones were ignored.",
        )
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("paths", "limits"),
    [
        (("/a", "/b", "/c", "/d"), {"max_pages": 4}),  # no page is left to request
        (("/a", "/b", "/c", "/d"), {"max_pages": 1}),
        (("/a", "/b", "/c", "/d"), {"max_depth": 0}),  # no link is followed
        (("/a", "/b", "/a", "/b", "/a#1", "/a#2", "#1", "#2", "#3", "/c"), {}),
    ],
    ids=["all pages requested", "one page", "no depth", "same links"],
)
async def test_ignored_links_that_change_nothing_are_not_reported(
    three_links, paths, limits
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return linked(*paths) if request.url.path == "/" else response("")

    result, _ = await crawl_result(handler, **limits)

    assert result.errors == () and not result.interrupted


@pytest.mark.asyncio
async def test_a_link_that_is_too_long_is_not_followed() -> None:
    longest = "/" + "a" * (MAX_ADDRESS_LENGTH - len("https://example.com/"))
    home = linked(
        longest,
        longest + "a",  # too long with the origin
        "/" + "\u00e9" * 2000,  # 12,000 characters in a request
        "/" + "a/../" * 1600 + "b",  # too long as it is written
        "/end",
    )
    pages = {"/robots.txt": response(""), "/": home}

    result, requests = await crawl_result(lambda r: pages.get(r.url.path, response("")))

    assert page_requests(requests) == ["/", longest, "/end"]
    assert result.errors == ()


# --- Versions: only the first ones of a technology are kept ---


def with_versions(*numbers: int, links: str = "") -> httpx.Response:
    scripts = [f'<script src="/jquery-3.{number}.0.js"></script>' for number in numbers]
    return response("".join(scripts) + '<script src="/jquery.js"></script>' + links)


def jquery_versions(result: CrawlResult) -> list[str | None]:
    return [item.version for item in FingerprintEngine().detect(result.observations)]


@pytest.mark.asyncio
async def test_the_versions_of_a_technology_are_limited_for_the_whole_crawl() -> None:
    pages = {
        "/robots.txt": response(""),
        "/": with_versions(
            *range(6), links='<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a>'
        ),
        "/a": with_versions(*range(4, 10)),  # ten different versions with the first page
        "/b": with_versions(*range(8, 14)),
        "/c": with_versions(20, 3),
    }

    full, _ = await crawl_result(lambda request: pages[request.url.path], max_pages=2)
    over, requests = await crawl_result(lambda request: pages[request.url.path], max_pages=4)

    kept = [f"3.{number}.0" for number in range(10)]
    assert (jquery_versions(full), full.errors, full.interrupted) == (kept, (), False)
    assert page_requests(requests) == ["/", "/a", "/b", "/c"]  # the other pages are still explored
    assert (jquery_versions(over), over.interrupted) == (kept, True)
    assert [(item.url, item.message, item.fatal) for item in over.errors] == [
        (
            "https://example.com/b",
            "More than 10 different versions of jquery were found: the next ones were ignored.",
            True,
        )
    ]


@pytest.mark.asyncio
async def test_each_technology_has_its_own_limit_of_versions() -> None:
    scripts = "".join(
        f'<script src="/{name}-3.{number}.0.js"></script>'
        for name, count in (("jquery", 11), ("bootstrap", 12), ("lodash", 10))
        for number in range(count)
    )

    result, _ = await crawl_result(lambda request: response(scripts))

    found = Counter(item.name for item in FingerprintEngine().detect(result.observations))
    assert found == {"jquery": 10, "bootstrap": 10, "lodash": 10}
    assert [item.message.split(" were ")[0] for item in result.errors] == [
        "More than 10 different versions of jquery",
        "More than 10 different versions of bootstrap",
    ]


# --- Time: the reading and the detection count in the duration of the scan ---


class Clock:
    """A clock that only moves when a test moves it."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


async def crawl_with(clock: Clock, handler, **limits) -> tuple[CrawlResult, list[httpx.Request]]:
    transport = RecordingTransport(handler)
    async with TargetClient(
        limits=ScanLimits(requests_per_second=10, **limits),
        resolver=FakeResolver((PUBLIC_IP,)),
        transport=transport,
        clock=clock,
    ) as client:
        return await BoundedCrawler(client).crawl("https://example.com/"), transport.requests


PARTLY = "This page was only partly analyzed: the maximum scan duration is exceeded."


def home_page(request: httpx.Request) -> httpx.Response:
    content = (
        '<head><meta name="generator" content="WordPress 6.4.2"><script src="/jquery-3.6.0.js">'
        '</script></head><h1>home</h1><script src="/bootstrap-4.5.2.js"></script>'
        '<a href="/a">a</a><a href="/b">b</a>'
    )
    if request.url.path == "/robots.txt":
        return response("User-agent: *\nDisallow: /a\nDisallow: /b")
    return httpx.Response(200, headers={"Server": "nginx/1.18.0"}, content=content.encode())


def names(result: CrawlResult) -> list[str]:
    return [item.name for page in result.observations for item in page.components or ()]


@pytest.mark.asyncio
async def test_the_time_can_run_out_while_a_page_is_read(monkeypatch) -> None:
    clock = Clock()
    original = ObservationHTMLParser.handle_data

    def handle_data(self: ObservationHTMLParser, data: str) -> None:
        if data == "home":
            clock.now = 300.0
        original(self, data)

    monkeypatch.setattr(ObservationHTMLParser, "handle_data", handle_data)

    result, requests = await crawl_with(clock, home_page)

    assert page_requests(requests) == ["/"]
    assert names(result) == ["nginx", "wordpress", "jquery"]  # what precedes is kept
    assert [(item.url, item.message, item.fatal) for item in result.errors] == [
        ("https://example.com/", PARTLY, True)
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("max_pages", [1, 25])  # the links are not followed, or they are
async def test_the_time_can_run_out_during_the_detection(monkeypatch, max_pages: int) -> None:
    clock = Clock()

    def join(page_url: str, address: str) -> str:
        if address == "/vue-3.4.15.js":
            clock.now = 300.0
        return urljoin(page_url, address)

    monkeypatch.setattr("patchwork.fingerprint.common.urljoin", join)
    others = [f"/{number}.js" for number in range(ALWAYS_ANALYZED)]
    scripts = [*others, "/jquery-3.6.0.js", "/vue-3.4.15.js", "/bootstrap-4.5.2.js"]
    content = "".join(f'<script src="{address}"></script>' for address in scripts)
    pages = {"/robots.txt": response(""), "/": response(f'{content}<a href="/a">a</a>')}

    result, requests = await crawl_with(
        clock, lambda request: pages[request.url.path], max_pages=max_pages
    )

    assert page_requests(requests) == ["/"]
    assert names(result) == ["jquery", "vuejs"]  # what was already found is kept
    assert [(item.url, item.message, item.fatal) for item in result.errors] == [
        ("https://example.com/", PARTLY, True)
    ]


@pytest.mark.asyncio
async def test_the_time_can_run_out_while_the_links_are_resolved(monkeypatch) -> None:
    clock = Clock()

    def slow_parse(content: bytes, check_time: Callable[[], None]) -> ObservationHTMLParser:
        page = parse_html(content, check_time)
        clock.now = 300.0
        return page

    monkeypatch.setattr("patchwork.recon.crawler.parse_html", slow_parse)

    result, requests = await crawl_with(clock, home_page)
    clock.now = 0.0
    alone, _ = await crawl_with(clock, home_page, max_pages=1)

    assert page_requests(requests) == ["/"]
    assert names(result) == ["nginx", "wordpress", "jquery", "bootstrap"]
    assert [(item.message, item.fatal) for item in result.errors] == [(PARTLY, True)]
    assert alone.errors == ()  # its links are not followed: nothing was left to do


@pytest.mark.asyncio
async def test_the_time_can_run_out_on_addresses_refused_by_robots(monkeypatch) -> None:
    clock = Clock()
    original = RobotFileParser.can_fetch

    def can_fetch(self: RobotFileParser, agent: str, url: str) -> bool:
        if url.endswith("/a"):
            clock.now = 300.0
        return original(self, agent, url)

    monkeypatch.setattr(RobotFileParser, "can_fetch", can_fetch)

    result, requests = await crawl_with(clock, home_page)

    assert page_requests(requests) == ["/"]
    assert [(item.url, item.message, item.fatal) for item in result.errors] == [
        ("https://example.com/b", "The maximum scan duration is exceeded.", True)
    ]


@pytest.mark.asyncio
async def test_each_page_is_read_once(monkeypatch) -> None:
    read: list[str] = []
    original = ObservationHTMLParser.feed

    def feed(self: ObservationHTMLParser, data: str) -> None:
        read.append(data)
        original(self, data)

    monkeypatch.setattr(ObservationHTMLParser, "feed", feed)
    pages = {"/robots.txt": response(""), "/": linked("/a", "/b"), "/a": linked("/")}

    result, _ = await crawl_result(lambda r: pages.get(r.url.path, response("last")))
    FingerprintEngine().detect(result.observations)

    assert read == [page.http.content.decode() for page in result.observations]
    assert len(read) == 3
