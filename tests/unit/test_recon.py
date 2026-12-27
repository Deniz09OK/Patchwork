from datetime import UTC, datetime

import httpx
import pytest

from patchwork.config import ScanLimits
from patchwork.recon.collector import ReconCollector
from patchwork.recon.cookies import collect_cookies
from patchwork.recon.html_parser import MAX_LINKS_PER_PAGE, parse_html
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


SCRIPTS = {
    "": True,
    "module": True,
    " Text/JavaScript ": True,
    "application/javascript; charset=utf-8": True,
    "0a1b2c-text/javascript": True,  # a service that runs the script itself
    "application/x-ecmascript": True,
    "text/plain": False,
    "application/json": False,
    "importmap": False,
    "text/x-template": False,
}


def test_only_the_scripts_that_are_run_are_kept() -> None:
    scripts = [f'<script type="{kind}" src="/{n}.js"></script>' for n, kind in enumerate(SCRIPTS)]
    page = parse_html(("".join(scripts) + '<script src="/none.js"></script>').encode())

    run = [f"/{number}.js" for number, kept in enumerate(SCRIPTS.values()) if kept]
    assert page.script_sources == [*run, "/none.js"]


OUTSIDE = (
    '<meta name="generator" content="out"><script src="/out.js"></script>'
    '<img src="/out.png"><link href="/out.css">'
)


@pytest.mark.parametrize(
    "content",
    [
        "<template>{}</template>",
        "<textarea>{}</textarea>",
        "<template><template></template>{}</template>",  # one of the two is still open
        "<template><textarea></template></textarea>{}</template>",  # this end tag is a text
        "</template></textarea></template><TEMPLATE>{}</TEMPLATE>",
    ],
)
def test_nothing_is_loaded_from_an_inert_element(content: str) -> None:
    inside = (
        '<html class="in"><meta name="generator" content="in"><script src="/in.js"></script>'
        '<img src="/in.png"><link href="/in.css">'
    )
    page = parse_html(f"{content.format(inside)}{OUTSIDE}".encode())

    assert page.script_sources == ["/out.js"]
    assert (page.link_hrefs, page.image_sources) == (["/out.css"], ["/out.png"])
    assert (page.generators, page.html_attributes) == (["out"], [])


def test_the_links_of_a_template_are_still_followed() -> None:
    page = parse_html(b'<template><a href="/in">in</a></template><a href="/out">out</a>')

    assert page.links == ["/in", "/out"]


def test_the_images_of_a_page_without_javascript_are_kept() -> None:
    page = parse_html(b'<noscript><img src="/wp-content/a.png"></noscript>')

    assert page.image_sources == ["/wp-content/a.png"]


def test_each_page_that_a_link_leads_to_counts_once() -> None:
    page = parse_html(
        b'<a href="/b">1</a><a href="/a#one">2</a><a href="/a#two">3</a><a href="/a">4</a>'
        b'<a href="#top">5</a><a href="#">6</a><a href="">7</a><a name="x">8</a>'
        b'<a href="?p=1">9</a>'
    )

    assert page.links == ["/b", "/a", "?p=1"]
    assert not page.links_ignored


def test_the_links_of_a_page_are_limited() -> None:
    links = [f'<a href="/{number}">link</a><a href="#{number}">note</a>' for number in range(5001)]
    full = parse_html("".join(links[:5000] * 2).encode())
    over = parse_html("".join(links).encode())

    assert MAX_LINKS_PER_PAGE == 5000
    assert full.links == over.links == [f"/{number}" for number in range(5000)]
    assert (full.links_ignored, over.links_ignored) == (False, True)


PIECES = {
    "start tag": "<p>",
    "end tag": "</p>",
    "text": "1 < 2 ",
    "comment": "<!--c-->",
    "declaration": "<!doctype html>",
    "instruction": "<?php ?>",
    "section": "<![CDATA[x]]>",
    "malformed section": "<![ x]>",
    "script": "<script>x</script>",
    "empty tag": "<br/>",
}


@pytest.mark.parametrize("piece", PIECES.values(), ids=PIECES)
def test_the_reading_of_a_page_stops_when_the_time_runs_out(piece: str) -> None:
    calls = 0

    def check_time() -> None:
        nonlocal calls
        calls += 1
        if calls == 10:
            raise TimeoutError

    head = (
        '<html lang="en"><meta name="generator" content="WordPress"><script src="/a.js"></script>'
    )
    page = parse_html(f"{head}{piece * 500}<script src='/late.js'></script>".encode(), check_time)

    assert calls == 10
    assert not page.complete
    assert (page.generators, page.script_sources) == (["WordPress"], ["/a.js"])


def test_a_page_that_is_read_in_time_is_complete() -> None:
    assert parse_html(b"<p>page</p><!-- never closed", lambda: None).complete
