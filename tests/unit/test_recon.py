from datetime import UTC, datetime

import httpx
import pytest

from patchwork.config import ScanLimits
from patchwork.recon.collector import ReconCollector
from patchwork.recon.cookies import collect_cookies
from patchwork.safety.client import TargetClient, TargetResponse
from tests.fakes import FakeResolver, RecordingTransport

PUBLIC_IP = "93.184.216.34"


@pytest.mark.asyncio
async def test_collector_observes_redirects_headers_and_cookies_without_values() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/start":
            return httpx.Response(
                302,
                headers=[
                    ("Location", "/final"),
                    ("Set-Cookie", "redirect=secret; Path=/; Secure"),
                ],
            )
        return httpx.Response(
            200,
            headers=[
                ("Server", "nginx"),
                ("X-Powered-By", "Patchwork-Test"),
                ("Set-Cookie", "session=secret; Domain=example.com; HttpOnly; SameSite=Lax"),
            ],
            content=b"<html>observed</html>",
        )

    transport = RecordingTransport(handler)
    async with TargetClient(
        limits=ScanLimits(requests_per_second=10),
        resolver=FakeResolver((PUBLIC_IP,)),
        transport=transport,
    ) as client:
        observation = await ReconCollector(client).collect("https://example.com/start")

    assert observation.http.url == "https://example.com/final"
    assert observation.http.status_code == 200
    assert observation.http.content == b"<html>observed</html>"
    assert observation.http.redirect_urls == ("https://example.com/start",)
    assert observation.http.header_values("SERVER") == ("nginx",)
    assert observation.http.header_values("x-powered-by") == ("Patchwork-Test",)
    assert observation.http.header_values("set-cookie") == ()
    assert observation.http.tls is None

    assert [cookie.name for cookie in observation.cookies] == ["redirect", "session"]
    redirect_cookie, session_cookie = observation.cookies
    assert redirect_cookie.secure is True
    assert redirect_cookie.http_only is False
    assert redirect_cookie.path == "/"
    assert redirect_cookie.domain is None
    assert redirect_cookie.same_site is None
    assert session_cookie.secure is False
    assert session_cookie.http_only is True
    assert session_cookie.domain == "example.com"
    assert session_cookie.path is None
    assert session_cookie.same_site == "lax"
    assert session_cookie.source_url == "https://example.com/final"
    assert "secret" not in repr(observation.cookies)


@pytest.mark.asyncio
@pytest.mark.parametrize(("year", "deleted"), [(2026, False), (2027, True)])
async def test_the_clock_of_the_collector_tells_which_cookies_are_deleted(year, deleted) -> None:
    headers = {"Set-Cookie": "session=secret; Expires=Thu, 31 Dec 2026 00:00:00 GMT"}
    async with TargetClient(
        limits=ScanLimits(requests_per_second=10),
        resolver=FakeResolver((PUBLIC_IP,)),
        transport=RecordingTransport(lambda request: httpx.Response(200, headers=headers)),
    ) as client:
        collector = ReconCollector(client, clock=lambda: datetime(year, 1, 1, tzinfo=UTC))
        observation = await collector.collect("https://example.com/")

    assert [cookie.deleted for cookie in observation.cookies] == [deleted]


def test_collect_cookies_without_set_cookie_gives_nothing() -> None:
    response = TargetResponse(
        status_code=204,
        headers=httpx.Headers(),
        url=httpx.URL("https://example.com"),
        content=b"",
    )

    assert collect_cookies([response], datetime.now(UTC)) == ((), ())


def test_html_parser_exposes_link_hrefs_and_html_attributes_separately_from_anchors() -> None:
    from patchwork.recon.html_parser import parse_html

    parsed = parse_html(
        b'<html lang="fr" data-wf-site="x"><head><link rel="stylesheet" href="/a.css">'
        b'<link href="/b.css"><link rel="icon"></head><body><a href="/page">p</a></body></html>'
    )

    assert parsed.link_hrefs == ["/a.css", "/b.css"]
    assert parsed.html_attributes == ["lang", "data-wf-site"]
    assert parsed.links == ["/page"]
