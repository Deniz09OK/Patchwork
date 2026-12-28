"""A value of the site that Patchwork cannot read is ignored: the rest of the site is analyzed.

The site is the raw local server of ``test_error_text_local``: an ordinary HTTP server would refuse
to send some of these headers.
"""

import functools
import json

import pytest

import patchwork.cli as cli
from patchwork.safety.ownership import ChallengeStore, Origin
from patchwork.safety.rate_limiter import AsyncRateLimiter
from patchwork.safety.verification import verify_ownership
from tests.integration.test_error_text_local import NOT_FOUND, answer_with, run, scan, serve

pytestmark = pytest.mark.integration

DIGITS = "9" * 5000
PLAIN = answer_with("200 OK", b"page", "Server: nginx/1.18.0")


@pytest.fixture(autouse=True)
def without_waiting(monkeypatch) -> None:
    """The rate of the requests and the waits between two attempts have their own tests."""

    async def acquire(self: AsyncRateLimiter) -> None:
        return None

    monkeypatch.setattr(AsyncRateLimiter, "acquire", acquire)
    monkeypatch.setattr("patchwork.safety.client._backoff_delay", lambda *_: 0.0)


def components(out) -> dict[str, str | None]:
    report = json.loads((out / "patchwork-report.json").read_text(encoding="utf-8"))
    return {item["name"]: item["version"] for item in report["components"]}


def test_a_site_full_of_unexpected_values_is_still_analyzed(tmp_path) -> None:
    robots = ["User-agent: *", "Crawl-delay: \u00b2", "Disallow: http://[", "Disallow: /private"]
    home = "".join(
        [
            f"<title>&#{DIGITS};</title>",
            '<script src="http://[/jquery.js"></script>',
            '<img src="http://[/wp-content/a.png">',
            f'<script src="/bootstrap-{DIGITS}.min.js"></script>',
            '<script src="/jquery-3.6.0.min.js"></script>',
            f'<a href="http://[/">0</a><a href="/&#{DIGITS};">1</a>',
            '<a href="/private">2</a><a href="/page">3</a>',
        ]
    )
    answers = {
        "/robots.txt": answer_with("200 OK", "\n".join(robots).encode(), "Set-Cookie: \u00e9=1"),
        "/": answer_with(
            "200 OK",
            home.encode(),
            "Server: nginx/1.18.0",
            f"X-Powered-By: PHP/{DIGITS}",
            "Set-Cookie: ville=Orl\u00e9ans",
        ),
        "/page": PLAIN,
    }

    with serve(answers) as site:
        code, _, everything, messages = scan(site, tmp_path / "out", "passive")

    assert (code, messages) == (0, {})
    assert "/page" in site.hits and "/private" not in site.hits
    assert "9" * 300 not in everything
    assert components(tmp_path / "out") == {
        "nginx": "1.18.0",
        "php": None,
        "bootstrap": None,
        "jquery": "3.6.0",
    }


@pytest.mark.parametrize(
    "wait",
    ["9" * 400, "Sat, 05 Dec 2026 12:00:00 +99999999999999999"],
    ids=["number too large", "impossible time zone"],
)
def test_an_extreme_wait_does_not_lose_the_pages_already_read(tmp_path, wait: str) -> None:
    home = answer_with("200 OK", b'<a href="/page">page</a>', "Server: nginx/1.18.0")
    limited = answer_with("429 Too Many Requests", b"", f"Retry-After: {wait}")

    with serve({"/robots.txt": NOT_FOUND, "/": home, "/page": limited}) as site:
        code, _, _, messages = scan(site, tmp_path / "out", "passive")

    assert code == 3
    assert list(messages) == ["/page"]
    assert components(tmp_path / "out") == {"nginx": "1.18.0"}


def test_a_page_with_a_long_character_reference_can_prove_the_ownership(
    monkeypatch, tmp_path
) -> None:
    monkeypatch.setattr(
        cli, "verify_ownership", functools.partial(verify_ownership, exempt_loopback=False)
    )
    answers: dict[str, bytes] = {}
    with serve(answers) as site:
        issued = ChallengeStore(cli.CHALLENGE_PATH).issue(Origin.parse(site.origin))
        tag = f'<meta name="patchwork-verify" content="{issued.token}">'
        answers["/"] = answer_with("200 OK", f"<title>&#{DIGITS};</title>{tag}".encode())
        in_the_body, _, _, _ = run(site, tmp_path / "out", "verify", site.origin, "--check")
        head = f"<head><title>&#{DIGITS};</title>{tag}</head>"
        answers["/"] = answer_with("200 OK", head.encode())
        in_the_head, _, _, _ = run(site, tmp_path / "out", "verify", site.origin, "--check")

    assert (in_the_body, in_the_head) == (2, 0)
