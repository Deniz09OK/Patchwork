"""An error message never quotes what the target sent, on the terminal or in a report.

The target is a raw local server: an ordinary HTTP server refuses to send these malformed answers.
"""

import functools
import json
import os
import socketserver
import ssl
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

import patchwork.cli as cli
from patchwork.safety.ownership import ChallengeStore, Origin
from patchwork.safety.rate_limiter import AsyncRateLimiter
from patchwork.safety.verification import verify_ownership

pytestmark = pytest.mark.integration

MARKER = "zq7Marker"  # under 32 characters: a report already masks a longer sequence
SENTENCE = "The HTTP response is invalid or incomplete (RemoteProtocolError)."
INVALID_REDIRECT = "The redirect contains an invalid URL."
REPORTS = ("patchwork-report.json", "patchwork-report.md", "patchwork-report.html")
MALFORMED = {
    "zero byte in a cookie": b"HTTP/1.1 200 OK\r\nSet-Cookie: session=zq7Marker\0; Path=/\r\n\r\n",
    "invalid header name": b"HTTP/1.1 200 OK\r\nBad zq7Marker name: x\r\n\r\n",
    "invalid status line": b"HTTP/1.1 OK zq7Marker\r\n\r\n",
    "folded header": b"HTTP/1.1 200 OK\r\nSet-Cookie: session=\r\n zq7Marker\0\r\n\r\n",
    "invalid chunk size": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzq7Marker\r\n",
    "invalid redirect": b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:zq7Marker/\r\n\r\n",
}
each_malformed_answer = pytest.mark.parametrize("answer", MALFORMED.values(), ids=MALFORMED)


def sentence_of(answer: bytes) -> str:
    return INVALID_REDIRECT if answer == MALFORMED["invalid redirect"] else SENTENCE


def answer_with(status: str, body: bytes = b"", *headers: str) -> bytes:
    lines = [f"HTTP/1.1 {status}", "Content-Type: text/html", *headers, "Connection: close"]
    return "\r\n".join([*lines, f"Content-Length: {len(body)}", "", ""]).encode() + body


HOME = answer_with("200 OK", b'<a href="/page">page</a>')
NOT_FOUND = answer_with("404 Not Found")


class RawSite(socketserver.ThreadingTCPServer):
    """Sends the exact bytes given for a path, whether they are valid HTTP or not."""

    daemon_threads = True

    def __init__(self, answers: dict[str, bytes], default: bytes) -> None:
        self.answers = answers
        self.default = default
        self.hits: list[str] = []
        super().__init__(("127.0.0.1", 0), RawHandler)

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


class RawHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        site: RawSite = self.server  # type: ignore[assignment]
        path = self.rfile.readline().split()[1].decode()
        while self.rfile.readline().strip():
            pass
        site.hits.append(path)
        self.wfile.write(site.answers.get(path, site.default))


@contextmanager
def serve(answers: dict[str, bytes], default: bytes = NOT_FOUND) -> Iterator[RawSite]:
    site = RawSite(answers, default)
    thread = threading.Thread(target=site.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    try:
        yield site
    finally:
        site.shutdown()
        site.server_close()
        thread.join(timeout=5)


@pytest.fixture(scope="module")
def tls() -> ssl.SSLContext:
    return httpx.create_ssl_context()


@pytest.fixture(autouse=True)
def without_waiting(monkeypatch, tls: ssl.SSLContext) -> None:
    """The rate of the requests has its own tests, and no answer here comes over TLS.

    Reading the list of authorities takes up to one second for each client.
    """

    async def acquire(self: AsyncRateLimiter) -> None:
        return None

    transport = httpx.AsyncHTTPTransport
    monkeypatch.setattr(AsyncRateLimiter, "acquire", acquire)
    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda **options: transport(**{**options, "verify": tls})
    )


def run(site: RawSite, out: Path, *arguments: str) -> tuple[int, str, str, dict]:
    """The exit code, the output, everything that was written, and the messages of the report."""
    result = CliRunner().invoke(cli.app, [*arguments, "--i-am-authorized", "--allow-private"])
    texts = [(out / name).read_text(encoding="utf-8") for name in REPORTS if out.exists()]
    pages = json.loads(texts[0])["scan"]["pages_not_explored"] if texts else []
    messages = {item["url"].removeprefix(site.origin): item["message"] for item in pages}
    return result.exit_code, result.stderr, "\n".join([result.output, *texts]), messages


def scan(site: RawSite, out: Path, mode: str, typed: str = "") -> tuple[int, str, str, dict]:
    formats = [item for name in ("json", "markdown", "html") for item in ("--format", name)]
    target = site.origin + typed
    return run(site, out, "scan", target, "--mode", mode, *formats, "--output", str(out))


@pytest.mark.parametrize("mode", ["passive", "active-safe"])
@each_malformed_answer
def test_a_malformed_first_page_is_not_quoted(tmp_path, answer: bytes, mode: str) -> None:
    with serve({"/": answer}) as site:
        code, stderr, everything, _ = scan(site, tmp_path / "out", mode)

    refused = f"Warning: page not explored {site.origin}/: {INVALID_REDIRECT}\n"
    failed = f"Reconnaissance failed: {SENTENCE}\n"
    assert "/" in site.hits and code == 3
    assert MARKER not in everything
    assert (refused if sentence_of(answer) == INVALID_REDIRECT else failed) in stderr


@pytest.mark.parametrize("mode", ["passive", "active-safe"])
@each_malformed_answer
def test_a_malformed_linked_page_is_not_quoted(tmp_path, answer: bytes, mode: str) -> None:
    with serve({"/": HOME, "/page": answer}) as site:
        code, stderr, everything, messages = scan(site, tmp_path / "out", mode)

    assert "/page" in site.hits and code == 0
    assert MARKER not in everything
    assert messages == {"/page": sentence_of(answer)}
    assert f"page not explored {site.origin}/page: {sentence_of(answer)}\n" in stderr


@pytest.mark.parametrize("mode", ["passive", "active-safe"])
@each_malformed_answer
def test_a_malformed_robots_file_is_not_quoted(tmp_path, answer: bytes, mode: str) -> None:
    with serve({"/robots.txt": answer, "/": HOME}) as site:
        code, _, everything, messages = scan(site, tmp_path / "out", mode)

    assert "/robots.txt" in site.hits and code == 3
    assert MARKER not in everything
    assert list(messages) == ["/"] and messages["/"].endswith(f": {sentence_of(answer)}")


@each_malformed_answer
def test_a_malformed_answer_to_a_probe_is_not_quoted(tmp_path, answer: bytes) -> None:
    with serve({"/": HOME, "/page": HOME, "/robots.txt": NOT_FOUND}, default=answer) as site:
        code, _, everything, _ = scan(site, tmp_path / "out", "active-safe")

    assert "/.git/HEAD" in site.hits and code == 3
    assert MARKER not in everything


@pytest.mark.parametrize("command", ["verify", "scan"])
@each_malformed_answer
def test_a_malformed_answer_to_the_verification_is_not_quoted(
    monkeypatch, tmp_path, answer: bytes, command: str
) -> None:
    monkeypatch.setattr(
        cli, "verify_ownership", functools.partial(verify_ownership, exempt_loopback=False)
    )
    with serve({}, default=answer) as site:
        ChallengeStore(cli.CHALLENGE_PATH).issue(Origin.parse(site.origin))
        if command == "verify":
            code, _, everything, _ = run(site, tmp_path / "out", "verify", site.origin, "--check")
        else:
            code, _, everything, _ = scan(site, tmp_path / "out", "active-safe")

    assert site.hits[0] == "/.well-known/patchwork-verify.txt" and code == 3
    assert MARKER not in everything


def test_the_value_of_a_cookie_on_two_lines_is_not_shown(tmp_path) -> None:
    folded = answer_with("200 OK", b"", "Set-Cookie: session=\r\n zq7Marker; Path=/")
    with serve({"/": folded}) as site:
        code, _, everything, _ = scan(site, tmp_path / "out", "passive")

    assert code == 0 and "1 page(s) explored." in everything
    assert MARKER not in everything


def pages_with(cookies: dict[str, list[str]]) -> dict[str, bytes]:
    headers = {path: [f"Set-Cookie: {item}" for item in items] for path, items in cookies.items()}
    return {
        "/": answer_with("200 OK", b'<a href="/old">page</a>', *headers["/"]),
        "/old": answer_with("302 Found", b"", "Location: /page", *headers["/old"]),
        "/page": answer_with("200 OK", b"", *headers["/page"]),
    }


def test_headers_without_a_cookie_name_only_add_one_line_on_the_terminal(tmp_path) -> None:
    named = {
        "/": ["sid=zq7Marker; Path=/; Secure", 'prefs={"id":"zq7Marker"}; Partitioned'],
        "/old": ["gone=zq7Marker; Max-Age=0"],
        "/page": ["PHPSESSID=zq7Marker; Path=/;; HttpOnly", "sid==zq7Marker; Priority=High"],
    }
    nameless = {"/": ["zq7Marker; Secure", "=zq7Marker"], "/old": ["zq7Marker"], "/page": ["; a"]}
    with serve(pages_with(named)) as site:
        code, stderr, everything, _ = scan(site, tmp_path / "named", "passive")
        site.answers = pages_with({path: [*nameless[path], *named[path]] for path in named})
        same_code, warned, everything_else, _ = scan(site, tmp_path / "both", "passive")
    texts = [(tmp_path / name / REPORTS[0]).read_text("utf-8") for name in ("named", "both")]
    reports = [json.loads(text) | {"generated_at": None} for text in texts]

    assert code == same_code == 0
    assert "Warning" not in stderr and warned.count("Warning") == 1
    assert "\nWarning: 4 Set-Cookie header(s) without a cookie name were ignored.\n" in warned
    assert MARKER not in everything + everything_else
    assert reports[0] == reports[1]
    assert [component["name"] for component in reports[0]["components"]] == ["php"]


# --- The address of a page can hold a token ---------------------------------------------------


@pytest.mark.parametrize("mode", ["passive", "active-safe"])
def test_the_parameters_of_a_linked_page_are_not_shown(tmp_path, mode: str) -> None:
    home = answer_with("200 OK", b'<a href="/page?token=zq7Marker&amp;a=1#zq7Marker">page</a>')
    broken = MALFORMED["invalid status line"]
    with serve({"/": home, "/page?token=zq7Marker&a=1": broken}) as site:
        code, stderr, everything, messages = scan(site, tmp_path / "out", mode)

    assert "/page?token=zq7Marker&a=1" in site.hits and code == 0
    assert MARKER not in everything
    assert messages == {"/page": SENTENCE}
    assert f"\nWarning: page not explored {site.origin}/page: {SENTENCE}\n" in stderr


@pytest.mark.parametrize("typed", ["/?token=zq7Marker", "/#zq7Marker", "/?a=zq7Marker#zq7Marker"])
def test_only_the_address_that_was_typed_is_repeated_in_full(tmp_path, typed: str) -> None:
    refused = answer_with("200 OK", b"User-agent: *\nDisallow: /")
    with serve({"/robots.txt": refused}) as site:
        _, stderr, everything, _ = scan(site, tmp_path / "out", "passive", typed)
    first_line, _, rest = everything.partition("\n")

    assert first_line == f"Authorization confirmed for {site.origin}{typed}."
    assert MARKER not in rest
    assert f"\nWarning: page not explored {site.origin}/: crawling forbidden: " in stderr


def test_a_cookie_that_python_cannot_read_writes_nothing_on_the_terminal(tmp_path) -> None:
    header = "Set-Cookie: sid=zq7Marker; Max-Age"
    home = {"HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}
    with serve(
        {"/": answer_with("200 OK", b"", header)}, answer_with("404 No", b"", header)
    ) as site:
        command = [sys.executable, "-m", "patchwork", "scan", site.origin, "--mode", "active-safe"]
        done = subprocess.run(  # noqa: S603
            [*command, "--i-am-authorized", "--allow-private"],
            capture_output=True,
            cwd=tmp_path,
            encoding="utf-8",
            env={**os.environ, **home, "PYTHONIOENCODING": "utf-8"},
            timeout=60,
        )

    assert len(site.hits) == 5 and done.returncode == 0  # robots.txt, the page and three probes
    assert done.stderr.splitlines() == [
        f"Authorization confirmed for {site.origin}.",
        f"active-safe mode: verifying ownership of {site.origin}.",
        "Ownership proof: loopback_exempt (loopback).",
    ]
