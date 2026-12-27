"""The limits of memory and time cover the whole work: the results stay partial, never lost."""

import functools
import gzip
import itertools
import json
import time
import unicodedata
import zlib

import pytest

import patchwork.cli as cli
from patchwork.recon.html_parser import ObservationHTMLParser
from patchwork.safety.client import TargetClient
from patchwork.safety.ownership import ChallengeStore, Origin
from patchwork.safety.verification import verify_ownership
from tests.integration.test_error_text_local import (
    HOME,
    NOT_FOUND,
    REPORTS,
    RawHandler,
    RawSite,
    answer_with,
    run,
    scan,
    serve,
)
from tests.integration.test_unexpected_values_local import components, without_waiting

pytestmark = pytest.mark.integration
__all__ = ["without_waiting"]  # used for every test of this module

TWICE = "The response is compressed more than once: its body is not read"
PAGE = b'<script src="/jquery-3.6.0.min.js"></script><a href="/page">page</a>'
COMPRESSED_TWICE = answer_with(
    "200 OK", gzip.compress(gzip.compress(PAGE)), "Content-Encoding: gzip, gzip"
)


@pytest.mark.parametrize(
    ("encoding", "body"),
    [("gzip", gzip.compress(PAGE)), ("deflate", zlib.compress(PAGE))],
    ids=["gzip", "deflate"],
)
def test_a_compressed_site_is_analyzed_in_one_reading(
    monkeypatch, tmp_path, encoding: str, body: bytes
) -> None:
    read: list[str] = []
    original = ObservationHTMLParser.feed

    def feed(self: ObservationHTMLParser, data: str) -> None:
        read.append(data)
        original(self, data)

    monkeypatch.setattr(ObservationHTMLParser, "feed", feed)
    robots = gzip.compress(b"User-agent: *\nDisallow: /private")
    answers = {
        "/robots.txt": answer_with("200 OK", robots, "Content-Encoding: gzip"),
        "/": answer_with("200 OK", body, f"Content-Encoding: {encoding}"),
    }
    with serve(answers) as site:
        code, _, _, messages = scan(site, tmp_path / "out", "passive")

    assert (code, messages) == (0, {})
    assert site.hits == ["/robots.txt", "/", "/page"]
    assert components(tmp_path / "out") == {"jquery": "3.6.0"}
    assert len(read) == 2 and read[0] == PAGE.decode()  # two pages, each one read once


def test_a_first_page_that_is_compressed_twice_stops_the_scan(tmp_path) -> None:
    with serve({"/": COMPRESSED_TWICE}) as site:
        code, stderr, _, _ = scan(site, tmp_path / "out", "passive")

    assert code == 3 and site.hits == ["/robots.txt", "/"]
    assert f"Reconnaissance failed: {TWICE}.\n" in stderr


def test_a_robots_file_that_is_compressed_twice_forbids_everything(tmp_path) -> None:
    with serve({"/robots.txt": COMPRESSED_TWICE, "/": HOME}) as site:
        code, _, _, messages = scan(site, tmp_path / "out", "passive")

    assert code == 3 and site.hits == ["/robots.txt"]
    assert list(messages) == ["/"] and messages["/"].endswith(f": {TWICE}.")


@pytest.mark.parametrize("status", ["200 OK", "404 Not Found"])
def test_a_linked_page_that_is_compressed_twice_makes_the_scan_partial(tmp_path, status) -> None:
    answers = {
        "/robots.txt": NOT_FOUND,
        "/": answer_with("200 OK", b'<a href="/page">1</a><a href="/other">2</a>'),
        "/page": COMPRESSED_TWICE.replace(b"200 OK", status.encode(), 1),
        "/other": answer_with("200 OK", b"other", "Server: nginx/1.18.0"),
    }
    with serve(answers) as site:
        code, stderr, _, messages = scan(site, tmp_path / "out", "passive")

    assert (code, messages) == (3, {"/page": f"{TWICE}."})
    assert f"Warning: page not explored {site.origin}/page: {TWICE}.\n" in stderr
    assert site.hits == ["/robots.txt", "/", "/page", "/other"]
    assert components(tmp_path / "out") == {"nginx": "1.18.0"}


def test_a_probe_with_an_answer_that_is_compressed_twice_is_not_conclusive(tmp_path) -> None:
    answers = {"/robots.txt": NOT_FOUND, "/": answer_with("200 OK", b"home")}
    with serve(answers, default=COMPRESSED_TWICE) as site:
        code, stderr, _, _ = scan(site, tmp_path / "out", "active-safe")

    assert code == 3 and site.hits.count("/.git/HEAD") == 1
    assert TWICE in stderr


def test_a_proof_that_is_compressed_twice_is_refused(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(
        cli, "verify_ownership", functools.partial(verify_ownership, exempt_loopback=False)
    )
    with serve({}, default=COMPRESSED_TWICE) as site:
        ChallengeStore(cli.CHALLENGE_PATH).issue(Origin.parse(site.origin))
        code, _, everything, _ = run(site, tmp_path / "out", "verify", site.origin, "--check")

    assert code == 3 and "response compressed more than once: not read" in everything


class SlowHandler(RawHandler):
    """Sends ``/page`` one byte at a time, without end."""

    def handle(self) -> None:
        site: RawSite = self.server  # type: ignore[assignment]
        super().handle()
        if site.hits[-1] == "/page":
            try:
                while True:
                    self.wfile.write(b"a")
                    time.sleep(0.02)
            except ConnectionError:
                pass


def test_a_page_that_never_ends_is_stopped_after_the_duration_of_a_request(
    monkeypatch, tmp_path
) -> None:
    monkeypatch.setattr("patchwork.safety.client.REQUEST_DURATION_SECONDS", 3)
    answers = {
        "/robots.txt": NOT_FOUND,
        "/": answer_with("200 OK", b'<a href="/page">1</a><a href="/other">2</a>'),
        "/page": b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n",
        "/other": answer_with("200 OK", b"other", "Server: nginx/1.18.0"),
    }
    with serve(answers) as site:
        site.RequestHandlerClass = SlowHandler
        code, _, _, messages = scan(site, tmp_path / "out", "passive")

    assert (code, messages) == (0, {"/page": "The response was not complete after 3 s."})
    assert site.hits == ["/robots.txt", "/", "/page", "/other"]
    assert components(tmp_path / "out") == {"nginx": "1.18.0"}


@pytest.mark.parametrize("status", ["429 Too Many Requests", "503 Service Unavailable"])
def test_a_site_that_asks_for_a_long_wait_is_not_requested_again(tmp_path, status: str) -> None:
    answers = {
        "/robots.txt": NOT_FOUND,
        "/": answer_with("200 OK", b'<a href="/page">1</a><a href="/other">2</a>'),
        "/page": answer_with(status, b"", "Retry-After: 60"),
    }
    with serve(answers) as site:
        code, _, _, messages = scan(site, tmp_path / "out", "passive")

    assert code == 3 and site.hits == ["/robots.txt", "/", "/page"]
    assert list(messages) == ["/page"] and "asks to wait 60 s" in messages["/page"]


@pytest.mark.parametrize(
    "elements",
    [b"<p>text</p>" * 1000, b"".join(b'<link href="/%d.css">' % n for n in range(200))],
    ids=["reading", "detection"],
)
def test_the_time_that_runs_out_in_a_page_gives_a_partial_report(
    monkeypatch, tmp_path, elements: bytes
) -> None:
    seconds = itertools.count()  # one second passes each time the clock is read
    monkeypatch.setattr(
        cli, "TargetClient", functools.partial(TargetClient, clock=lambda: float(next(seconds)))
    )
    page = PAGE + elements + b'<link href="/bootstrap-4.5.2.min.css">'
    answers = {"/robots.txt": NOT_FOUND, "/": answer_with("200 OK", page, "Server: nginx/1.18.0")}

    with serve(answers) as site:
        code, stderr, _, messages = scan(site, tmp_path / "out", "passive")

    reason = "This page was only partly analyzed: the maximum scan duration is exceeded."
    assert (code, messages) == (3, {"/": reason})
    assert f"Warning: page partly explored {site.origin}/: {reason}\n" in stderr
    assert site.hits == ["/robots.txt", "/"]
    assert components(tmp_path / "out") == {"nginx": "1.18.0", "jquery": "3.6.0"}
    report = json.loads((tmp_path / "out" / REPORTS[0]).read_text(encoding="utf-8"))
    assert report["scan"]["pages_explored"] == 1 and report["scan"]["crawl_interrupted"]
    for name in REPORTS[1:]:
        assert reason in (tmp_path / "out" / name).read_text(encoding="utf-8")


def test_the_addresses_that_are_too_long_are_ignored_without_a_message(
    monkeypatch, tmp_path
) -> None:
    converted = []
    original = unicodedata.normalize

    def normalize(form: str, text: str) -> str:
        converted.append(len(text))
        return original(form, text)

    monkeypatch.setattr(unicodedata, "normalize", normalize)
    site_name = "\u00e9" * 20_000 + ".test"
    home = (
        f'<meta name="generator" content="Joomla! 4.4.2 http://{site_name}/">'
        f'<script src="//{site_name}/jquery-1.7.1.js"></script>'
        f'<link href="//{site_name}/bootstrap-4.5.2.css"><img src="//{site_name}/wp-content/a">'
        f'<a href="//{site_name}/">1</a><a href="/{"a" * 8000}">2</a>'
    )
    robots = f"User-agent: *\nDisallow: //{site_name}/\nDisallow: /private"
    answers = {
        "/robots.txt": answer_with("200 OK", robots.encode()),
        "/": answer_with(
            "200 OK",
            home.encode() + PAGE + b'<a href="/private">3</a>',
            f"Server: Apache/2.4.38 (http://{site_name[-1000:]}/)",
        ),
        "/page": answer_with("200 OK", b"page"),
    }

    with serve(answers) as site:
        code, _, _, messages = scan(site, tmp_path / "out", "passive")

    assert (code, messages) == (0, {})
    assert site.hits == ["/robots.txt", "/", "/page"]
    assert components(tmp_path / "out") == {
        "apache": "2.4.38",
        "joomla": "4.4.2",
        "jquery": "3.6.0",
    }
    assert max(converted, default=0) <= 253  # the longest name of the DNS


def test_too_many_links_give_a_partial_report(tmp_path) -> None:
    links = "".join(f'<a href="/private/{number}">link</a>' for number in range(5001))
    answers = {
        "/robots.txt": answer_with("200 OK", b"User-agent: *\nDisallow: /private/"),
        "/": answer_with("200 OK", f'{links}<a href="/page">page</a>'.encode()),
    }
    with serve(answers) as site:
        code, _, _, messages = scan(site, tmp_path / "out", "passive")

    assert code == 3 and site.hits == ["/robots.txt", "/"]
    assert messages == {
        "/": "This page has more than 5000 different links: the next ones were ignored."
    }
