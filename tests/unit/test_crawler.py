import httpx
import pytest

from patchwork.config import ScanLimits
from patchwork.recon.crawler import BoundedCrawler
from patchwork.safety.client import TargetClient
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
        observations = await BoundedCrawler(client).crawl(start_url)
    return tuple(item.http.url for item in observations), transport.requests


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
        ),
    }

    urls, _ = await crawl(lambda request: pages[request.url.path])

    assert urls == ("https://example.com/",)
