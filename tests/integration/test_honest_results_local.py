"""A scan never says more than what was read and compared: complete runs on local sites."""

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from typer.testing import CliRunner

import patchwork.cli as cli
from tests.integration.test_cli_reports_local import (
    NAMES,
    FakeApis,
    apis,
    no_public_network,
    point_clients_at,
    valid_against_schema,
)
from tests.integration.test_error_text_local import NOT_FOUND, RawSite, answer_with, serve
from tests.integration.test_unexpected_values_local import without_waiting

pytestmark = pytest.mark.integration
__all__ = ["apis", "no_public_network", "without_waiting"]  # fixtures used by this module

NOTHING_FOUND = "No applicable CVE was found"
NOTHING_COMPARED = "Nothing was compared with the CVEs"


@pytest.fixture(autouse=True)
def local_sources(monkeypatch, apis) -> Iterator[None]:
    point_clients_at(monkeypatch, apis.server_port)
    yield


class Run:
    """A scan with the CVEs, and its three reports."""

    def __init__(self, site: RawSite, out: Path, *options: str) -> None:
        formats = [item for name in ("json", "markdown", "html") for item in ("--format", name)]
        arguments = ["scan", site.origin, "--i-am-authorized", "--allow-private", "--check-cve"]
        result = CliRunner().invoke(cli.app, [*arguments, *options, *formats, "--output", str(out)])
        self.code, self.stdout, self.stderr = result.exit_code, result.stdout, result.stderr
        self.json, self.markdown, self.html = (
            (out / name).read_text(encoding="utf-8") for name in NAMES
        )
        self.data = json.loads(self.json)
        valid_against_schema(self.data)
        self.everything = (self.stdout + self.stderr, self.json, self.markdown, self.html)
        asked = (product for source, product in FakeApis.requests if source == "nvd")
        self.asked = sorted(set(asked))

    @property
    def not_assessed(self) -> list[tuple[str, str | None]]:
        listed = self.data["cve_correlation"]["unassessed_components"]
        return [(item["name"], item["version"]) for item in listed]


def page(content: bytes = b"", *headers: str, status: str = "200 OK") -> dict[str, bytes]:
    return {"/robots.txt": NOT_FOUND, "/": answer_with(status, content, *headers)}


# --- The start page answers with an error ------------------------------------------------------

LIBRARY = b'<script src="/jquery-3.4.1.js"></script>'
ERRORS = {
    "401 Unauthorized": "the site asks for a password",
    "403 Forbidden": "the site refuses access to it",
    "404 Not Found": "it does not exist. Scan the address of a page that exists.",
    "410 Gone": "it does not exist. Scan the address of a page that exists.",
    "500 Internal Server Error": "the site is in error",
}


@pytest.mark.parametrize("mode", ["passive", "active-safe"])
@pytest.mark.parametrize(("status", "words"), ERRORS.items(), ids=[item[:3] for item in ERRORS])
def test_a_start_page_in_error_is_analyzed_and_gives_code_3(
    tmp_path, status: str, words: str, mode: str
) -> None:
    answers = page(b'<a href="/page">page</a>', "Server: nginx/1.18.0", status=status)
    answers["/page"] = answer_with("200 OK", LIBRARY)
    with serve(answers) as site:
        run = Run(site, tmp_path / "out", "--mode", mode, "--fail-on", "low")

    message = f"The start page answers HTTP {status[:3]}: {words}"
    assert run.code == 3 and site.hits[:3] == ["/robots.txt", "/", "/page"]
    assert f"Warning: error page explored {site.origin}/: {message}" in run.stderr
    assert "Warning: the results are partial.\n" in run.stderr
    assert all(message in text for text in run.everything)
    assert {item["name"] for item in run.data["components"]} == {"nginx", "jquery"}
    assert [item["id"] for item in run.data["findings"]] == ["CVE-2026-1001", "CVE-2026-1002"]
    assert run.data["scan"]["crawl_interrupted"] and run.data["scan"]["pages_explored"] == 2


SLOW_DOWN = {
    "no wait": (
        "Retry-After: 0",
        3,
        "The target returned three consecutive 429/503 responses.",
    ),
    "a long wait": (
        "Retry-After: 11",
        1,
        "The target is rate limiting (429/503) and asks to wait 11 s: no further attempt.",
    ),
}


@pytest.mark.parametrize("status", ["429 Too Many Requests", "503 Service Unavailable"])
@pytest.mark.parametrize(("header", "attempts", "sentence"), SLOW_DOWN.values(), ids=[*SLOW_DOWN])
def test_a_start_page_that_asks_to_slow_down_stops_the_scan_without_a_report(
    tmp_path, status: str, header: str, attempts: int, sentence: str
) -> None:
    with serve(page(LIBRARY, header, status=status)) as site:
        arguments = ["scan", site.origin, "--i-am-authorized", "--allow-private"]
        out = tmp_path / "out"
        result = CliRunner().invoke(cli.app, [*arguments, "--format", "json", "--output", str(out)])

    assert result.exit_code == 3 and site.hits == ["/robots.txt", *["/"] * attempts]
    assert result.stderr.endswith(f"failed: {sentence} Scan it again later.\n")
    assert not out.exists()


def test_a_broken_link_changes_nothing(tmp_path) -> None:
    with serve(page(b'<a href="/missing">page</a>', "Server: nginx/1.18.0")) as site:
        run = Run(site, tmp_path / "out")

    assert run.code == 0 and "/missing" in site.hits and "Warning" not in run.stderr
    assert run.data["scan"]["pages_not_explored"] == []


# --- What was not compared with the CVEs -------------------------------------------------------

TECHNOLOGY = "technology that Patchwork does not compare"
NOT_COMPARED = {
    "nothing": (b"", [], [], ""),
    "a branch": (b"", ["Server: Apache/2.4"], [("apache", "2.4")], "partial version"),
    "no version": (
        b'<script src="/jquery.js">',
        [],
        [("jquery", None)],
        "unknown version",
    ),
    "Bootstrap": (b'<link href="/bootstrap-3.3.7.css">', [], [("bootstrap", "3.3.7")], TECHNOLOGY),
}


@pytest.mark.parametrize(
    ("content", "headers", "listed", "reason"), NOT_COMPARED.values(), ids=NOT_COMPARED
)
def test_a_scan_that_compares_nothing_says_why_and_keeps_code_0(
    tmp_path, content: bytes, headers: list[str], listed: list, reason: str
) -> None:
    with serve(page(content, *headers)) as site:
        run = Run(site, tmp_path / "out")

    assert (run.code, run.asked, run.not_assessed) == (0, [], listed)
    assert run.data["cve_correlation"]["complete"] is True
    assert f"\n{NOTHING_COMPARED}.\n" in run.stdout
    for text in (run.markdown, run.html):
        assert f"{NOTHING_COMPARED}: " in text
    for text in run.everything:
        assert NOTHING_FOUND not in text
    for name, version in listed:
        label = f"{name} {version}" if version else name
        assert f"\nNot compared with the CVEs ({reason}): {label}.\n" in run.stdout
        assert f"\n- {label}: {reason}\n" in run.markdown
        assert f"<li>{label}: {reason}</li>" in run.html


def test_the_components_that_are_never_compared_are_named_next_to_the_others(tmp_path) -> None:
    headers = ["Server: nginx/1.18.0", "X-Jenkins: 2.441"]
    content = b'<link href="/bootstrap-3.3.7.css">' + LIBRARY
    with serve(page(content, *headers)) as site:
        run = Run(site, tmp_path / "out")

    assert run.code == 0 and run.not_assessed == [("bootstrap", "3.3.7"), ("jenkins", "2.441")]
    assert run.data["cve_correlation"]["complete"] is True
    checks = {item["name"]: item["cve_check"] for item in run.data["components"]}
    assert checks == {
        "bootstrap": "not_applicable",
        "jenkins": "not_applicable",
        "jquery": "assessed",
        "nginx": "assessed",
    }
    # In the order of the detection on the terminal, sorted in the reports.
    left_out = f"Not compared with the CVEs ({TECHNOLOGY}): jenkins 2.441, bootstrap 3.3.7."
    assert f"\n{left_out}\n" in run.stdout
    for text in (run.markdown, run.html):
        assert "cannot compare with the CVEs: bootstrap 3.3.7, jenkins 2.441." in text


def test_a_failure_of_the_nvd_is_not_an_absence_of_cve(tmp_path) -> None:
    FakeApis.statuses = {"nvd": 503}
    with serve(page(LIBRARY, "Server: nginx/1.18", "X-Powered-By: PHP/8.1.28")) as site:
        run = Run(site, tmp_path / "out")

    assert run.code == 3
    assert run.not_assessed == [("jquery", "3.4.1"), ("nginx", "1.18"), ("php", "8.1.28")]
    assert run.data["cve_correlation"]["complete"] is False
    assert "CVE correlation failed: no NVD data available" in run.stderr
    assert "NVD unavailable for: php 8.1.28, jquery 3.4.1." in run.stderr
    assert "\nNot compared with the CVEs (partial version): nginx 1.18.\n" in run.stdout
    for text in run.everything:
        assert NOTHING_FOUND not in text
    for text in (run.markdown, run.html):
        assert f"{NOTHING_COMPARED}: NVD gave no usable data." in text
        assert "not assessed for lack of NVD data: jquery 3.4.1, php 8.1.28." in text
        assert "cannot compare with the CVEs: nginx 1.18 (partial version)." in text


# --- The packages of the distributions ---------------------------------------------------------


def test_the_package_of_a_distribution_is_told_and_its_cves_still_count(tmp_path) -> None:
    headers = ["Server: nginx/1.18.0 (Ubuntu zq7Marker)", "X-Powered-By: PHP/8.1.28"]
    with serve(page(LIBRARY, *headers)) as site:
        run = Run(site, tmp_path / "out", "--fail-on", "critical")

    warning = (
        "nginx 1.18.0 comes from a package of the Ubuntu distribution, which often fixes a CVE"
    )
    assert run.code == 1  # its CVE is critical
    assert run.stderr.count(" comes from a package of ") == 1 == run.stderr.count(warning)
    assert "zq7Marker" not in run.stdout + run.stderr
    findings = [item for item in run.data["findings"] if item["component"]["name"] == "nginx"]
    assert [item["confidence"] for item in findings] == ["probable"]
    caveats = {
        item["name"]: [text for text in item["remediation"]["caveats"] if " package of " in text]
        for item in run.data["components"]
    }
    assert [len(caveats[name]) for name in ("jquery", "nginx", "php")] == [0, 1, 0]
    assert caveats["nginx"][0].startswith(warning)
    for text in (run.markdown, run.html):
        assert text.index(warning) < text.index("Scan summary") < text.index("CVE-2026-1001 on")


# --- A home page that redirects, with the probes -----------------------------------------------


@pytest.mark.parametrize("location", ["/login.php", "/fr/"])
def test_a_home_page_that_redirects_to_another_page_is_a_complete_result(
    tmp_path, location: str
) -> None:
    answers = {
        "/robots.txt": NOT_FOUND,
        "/": answer_with("302 Found", b"", f"Location: {location}"),
        location: answer_with("200 OK", b"login"),
    }
    with serve(answers) as site:
        run = Run(site, tmp_path / "out", "--mode", "active-safe")

    assert run.code == 0, run.stderr
    # The page is explored, then the three probes: the redirect of the last one is not followed.
    probes = ["/.git/HEAD", "/server-status", "/"]
    assert site.hits == ["/robots.txt", "/", location, *probes]
    listing = run.data["probes"]["results"][2]
    assert (listing["outcome"], listing["reason"], listing["confidence"]) == (
        "not_exposed",
        "signature_absent",
        "possible",
    )
    assert run.data["data_quality"]["probes"]["complete"] is True


@pytest.mark.parametrize("location", ["http://127.0.0.1:9/", "/", "//?a=b"])
def test_every_other_redirect_of_a_home_page_stays_without_a_conclusion(
    tmp_path, location: str
) -> None:
    with serve(page(b"", f"Location: {location}", status="302 Found")) as site:
        run = Run(site, tmp_path / "out", "--mode", "active-safe")

    assert run.code == 3
    assert run.data["probes"]["results"][2]["outcome"] == "inconclusive"
