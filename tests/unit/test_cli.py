import contextlib
import re
import sqlite3

import pytest
from typer.testing import CliRunner

from patchwork import __version__
from patchwork.cli import app
from patchwork.cve.cache import SQLiteCache
from patchwork.cve.service import CVEAssessment
from patchwork.models import (
    Component,
    Confidence,
    CVEFinding,
    HttpObservation,
    ReconObservation,
    Severity,
)
from patchwork.recon.crawler import CrawlError, CrawlResult
from patchwork.safety.errors import InvalidTargetError

runner = CliRunner()
CVES_NOT_CHECKED = "The CVEs were not checked: add --check-cve to look for known vulnerabilities."


def test_version() -> None:
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0
    assert f"patchwork {__version__}" in result.output


def test_scan_requires_explicit_authorization() -> None:
    result = runner.invoke(app, ["scan", "https://example.com"])

    assert result.exit_code == 2
    assert "--i-am-authorized" in result.output
    assert "Unauthorized scanning may be illegal" in result.output


@pytest.mark.parametrize(
    "arguments",
    [["scan", "https://example.com"], ["verify", "https://example.com", "--check"]],
)
def test_missing_authorization_shows_the_legal_warning_on_stderr_and_sends_nothing(
    monkeypatch, arguments
) -> None:
    def no_request(*args, **kwargs):
        raise AssertionError("no request may be sent without authorization")

    monkeypatch.setattr("patchwork.cli._collect", no_request)
    monkeypatch.setattr("patchwork.cli.verify_ownership", no_request)
    monkeypatch.setattr("patchwork.cli.run_probes", no_request)

    result = runner.invoke(app, arguments)

    assert result.exit_code == 2
    assert result.stdout == ""
    assert (
        "Only scan systems that you own or for which you have explicit written authorization. "
        "Unauthorized scanning may be illegal."
    ) in result.stderr


def test_environment_variables_cannot_replace_the_authorization_flag() -> None:
    result = runner.invoke(
        app,
        ["scan", "https://example.com"],
        env={"PATCHWORK_I_AM_AUTHORIZED": "true", "I_AM_AUTHORIZED": "true"},
    )

    assert result.exit_code == 2


def test_authorized_scan_reports_crawled_pages_and_components(monkeypatch) -> None:
    calls = []

    async def fake_collect(target, *, allow_private, max_pages, max_depth):
        calls.append((target, allow_private, max_pages, max_depth))
        return CrawlResult(
            (
                ReconObservation(
                    http=HttpObservation(
                        url="http://lab.test/",
                        status_code=200,
                        headers=(("server", "nginx/1.18.0"),),
                        content=b"",
                        redirect_urls=(),
                        tls=None,
                    ),
                    cookies=(),
                ),
            )
        )

    monkeypatch.setattr("patchwork.cli._collect", fake_collect)
    result = runner.invoke(
        app,
        [
            "scan",
            "http://lab.test",
            "--i-am-authorized",
            "--allow-private",
            "--max-pages",
            "3",
            "--max-depth",
            "1",
        ],
    )

    assert result.exit_code == 0
    assert calls == [("http://lab.test", True, 3, 1)]
    assert "1 page(s) explored" in result.output
    assert "nginx - 1.18.0 - confidence: probable" in result.output


def test_scan_shows_the_number_of_a_partial_version(monkeypatch) -> None:
    content = (
        b'<meta name="generator" content="Drupal 10 (https://www.drupal.org)">'
        b'<script src="/bootstrap-4.js"></script>'
    )
    headers = (("server", "Apache/2.4"),)
    page = HttpObservation("https://example.com/", 200, headers, content, (), None)

    result = scan_crawl(monkeypatch, CrawlResult((ReconObservation(http=page, cookies=()),)))

    assert result.exit_code == 0
    assert "apache - 2.4 (partial version) - confidence: probable" in result.output
    assert "drupal - 10 (partial version) - confidence: probable" in result.output
    assert "bootstrap - 4 - confidence: probable" in result.output  # not compared with the CVEs


def test_scan_without_detected_component_says_so(monkeypatch) -> None:
    page = HttpObservation("https://example.com/", 200, (), b"", (), None)
    result = scan_crawl(monkeypatch, CrawlResult((ReconObservation(http=page, cookies=()),)))

    assert result.exit_code == 0
    assert "No technology detected" in result.output
    assert CVES_NOT_CHECKED not in result.output  # there is nothing to compare


def test_a_scan_without_check_cve_says_that_the_cves_were_not_checked(monkeypatch) -> None:
    result = scan_crawl(monkeypatch, CrawlResult((observation(),)))

    assert result.exit_code == 0
    assert result.stdout.splitlines()[-2:] == [
        "nginx - 1.18.0 - confidence: probable",
        CVES_NOT_CHECKED,
    ]


@pytest.mark.parametrize("found", [True, False])
def test_a_scan_with_check_cve_never_says_that_the_cves_were_not_checked(
    monkeypatch, found: bool
) -> None:
    findings = (finding(),) if found else ()

    result, _ = scan_with(monkeypatch, CVEAssessment(findings=findings, assessed=(NGINX,)))

    assert result.exit_code == 0 and CVES_NOT_CHECKED not in result.output


def test_scan_reports_reconnaissance_errors(monkeypatch) -> None:
    async def fail_collect(*args, **kwargs):
        raise InvalidTargetError("Cannot resolve the host 'lab.example'.")

    monkeypatch.setattr("patchwork.cli._collect", fail_collect)
    result = runner.invoke(app, ["scan", "https://lab.example", "--i-am-authorized"])

    assert result.exit_code == 3
    assert "Reconnaissance failed: Cannot resolve the host 'lab.example'." in result.output


def test_check_cve_reports_enriched_findings(monkeypatch) -> None:
    component = Component(
        name="nginx",
        version="1.18.0",
        evidence=(),
        confidence=Confidence.PROBABLE,
    )
    observation = ReconObservation(
        http=HttpObservation(
            url="https://example.com/",
            status_code=200,
            headers=(("server", "nginx/1.18.0"),),
            content=b"",
            redirect_urls=(),
            tls=None,
        ),
        cookies=(),
    )

    async def fake_collect(*args, **kwargs):
        return CrawlResult((observation,))

    async def fake_assess(components, *, allow_stale, api_key):
        assert components[0].name == component.name
        assert components[0].version == component.version
        assert allow_stale is False
        return CVEAssessment(
            assessed=(component,),
            findings=(
                CVEFinding(
                    cve_id="CVE-2026-0001",
                    description="Fixture synthétique",
                    component=component,
                    severity=Severity.CRITICAL,
                    priority=10_800,
                    cvss=5.0,
                    kev=True,
                    epss=0.75,
                    confidence=Confidence.PROBABLE,
                ),
            ),
        )

    monkeypatch.setattr("patchwork.cli._collect", fake_collect)
    monkeypatch.setattr("patchwork.cli._assess", fake_assess)
    result = runner.invoke(
        app,
        ["scan", "https://example.com", "--i-am-authorized", "--check-cve"],
    )

    assert result.exit_code == 0
    assert "CVE-2026-0001" in result.output
    assert "critical" in result.output
    assert "KEV" in result.output
    assert "EPSS 0.750" in result.output


def test_check_cve_without_applicable_finding_says_so(monkeypatch) -> None:
    observation = ReconObservation(
        http=HttpObservation(
            url="https://example.com/",
            status_code=200,
            headers=(("server", "nginx/1.18.0"),),
            content=b"",
            redirect_urls=(),
            tls=None,
        ),
        cookies=(),
    )

    async def fake_collect(*args, **kwargs):
        return CrawlResult((observation,))

    async def fake_assess(components, *, allow_stale, api_key):
        return CVEAssessment(findings=(), assessed=tuple(components))

    monkeypatch.setattr("patchwork.cli._collect", fake_collect)
    monkeypatch.setattr("patchwork.cli._assess", fake_assess)
    result = runner.invoke(
        app,
        ["scan", "https://example.com", "--i-am-authorized", "--check-cve"],
    )

    assert result.exit_code == 0
    assert "No applicable CVE was found" in result.output


def test_check_cve_corrupted_cache_is_a_clean_error(monkeypatch) -> None:
    observation = ReconObservation(
        http=HttpObservation(
            url="https://example.com/",
            status_code=200,
            headers=(("server", "nginx/1.18.0"),),
            content=b"",
            redirect_urls=(),
            tls=None,
        ),
        cookies=(),
    )

    async def fake_collect(*args, **kwargs):
        return CrawlResult((observation,))

    async def corrupted_cache(components, *, allow_stale, api_key):
        raise sqlite3.DatabaseError("file is not a database")

    monkeypatch.setattr("patchwork.cli._collect", fake_collect)
    monkeypatch.setattr("patchwork.cli._assess", corrupted_cache)
    result = runner.invoke(
        app,
        ["scan", "https://example.com", "--i-am-authorized", "--check-cve"],
    )

    assert result.exit_code == 3
    assert "local cache" in result.output
    assert "file is not a database" in result.output
    assert "Traceback" not in result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)


def test_check_cve_with_a_real_corrupted_cache_file(monkeypatch, tmp_path) -> None:
    corrupted = tmp_path / "cache.sqlite3"
    corrupted.write_text("pas une base SQLite", encoding="utf-8")
    observation = ReconObservation(
        http=HttpObservation(
            url="https://example.com/",
            status_code=200,
            headers=(("server", "nginx/1.18.0"),),
            content=b"",
            redirect_urls=(),
            tls=None,
        ),
        cookies=(),
    )

    async def fake_collect(*args, **kwargs):
        return CrawlResult((observation,))

    monkeypatch.setattr("patchwork.cli._collect", fake_collect)
    monkeypatch.setattr("patchwork.cli.CACHE_PATH", corrupted)
    result = runner.invoke(
        app,
        ["scan", "https://example.com", "--i-am-authorized", "--check-cve"],
    )

    assert result.exit_code == 3
    assert "CVE correlation failed" in result.output
    assert "Traceback" not in result.output


DELETE = "Delete this file to recreate it."
LATER = "Try again later."


def sqlite_error(kind: type[sqlite3.Error], code: int | None) -> sqlite3.Error:
    """An error as SQLite gives it: the code is an attribute, absent from some errors."""
    error = kind("reason of SQLite")
    if code is not None:
        error.sqlite_errorcode = code
    return error


def scan_with_cache_error(monkeypatch, error: Exception):
    async def broken_cache(components, *, allow_stale, api_key):
        raise error

    monkeypatch.setattr("patchwork.cli._assess", broken_cache)
    return scan_crawl(monkeypatch, CrawlResult((observation(),)), "--check-cve")


@pytest.mark.parametrize(
    ("code", "advice"),
    [
        (sqlite3.SQLITE_CORRUPT, DELETE),
        (sqlite3.SQLITE_CORRUPT_INDEX, DELETE),  # an extended code: the same kind of error
        (sqlite3.SQLITE_NOTADB, DELETE),
        (None, DELETE),
        (sqlite3.SQLITE_BUSY, LATER),
        (sqlite3.SQLITE_BUSY_SNAPSHOT, LATER),
        (sqlite3.SQLITE_LOCKED, LATER),
        (sqlite3.SQLITE_LOCKED_SHAREDCACHE, LATER),
        (sqlite3.SQLITE_READONLY, None),
        (sqlite3.SQLITE_CANTOPEN, None),
        (sqlite3.SQLITE_FULL, None),
        (sqlite3.SQLITE_IOERR_READ, None),
    ],
)
def test_only_a_damaged_cache_is_to_be_deleted(monkeypatch, code, advice) -> None:
    result = scan_with_cache_error(monkeypatch, sqlite_error(sqlite3.DatabaseError, code))

    assert result.exit_code == 3
    assert "CVE correlation failed: " in result.stderr and "reason of SQLite" in result.stderr
    assert [text for text in (DELETE, LATER) if text in result.stderr] == (
        [] if advice is None else [advice]
    )


def test_a_cache_that_another_program_uses_is_not_to_be_deleted(monkeypatch, tmp_path) -> None:
    path = tmp_path / "cache.sqlite3"
    SQLiteCache(path)
    monkeypatch.setattr("patchwork.cli.CACHE_PATH", path)
    real = sqlite3.connect
    monkeypatch.setattr(sqlite3, "connect", lambda database: real(database, timeout=0))

    with contextlib.closing(real(path)) as other:
        other.execute("BEGIN EXCLUSIVE")
        result = scan_crawl(monkeypatch, CrawlResult((observation(),)), "--check-cve")

    assert result.exit_code == 3
    assert (
        f"CVE correlation failed: another program is using the local cache {path} "
        "(database is locked). Try again later.\n" in result.stderr
    )


def test_a_folder_that_cannot_hold_the_cache_is_named_without_an_error_number(
    monkeypatch, tmp_path
) -> None:
    folder = tmp_path / ".patchwork"
    folder.write_text("a file, not a folder", encoding="utf-8")
    monkeypatch.setattr("patchwork.cli.CACHE_PATH", folder / "cache.sqlite3")

    result = scan_crawl(monkeypatch, CrawlResult((observation(),)), "--check-cve")

    assert result.exit_code == 3
    assert re.search(r"CVE correlation failed: [^\[\]]+ \(.*\.patchwork\)\.\n", result.stderr)
    assert "Errno" not in result.stderr and "WinError" not in result.stderr


# --- Corrélation CVE dégradée -----------------------------------------------------------------

NGINX = Component(name="nginx", version="1.18.0", evidence=(), confidence=Confidence.PROBABLE)
PHP = Component(name="php", version="7.4.3", evidence=(), confidence=Confidence.PROBABLE)
DRUPAL = Component(name="drupal", version="9.0.0", evidence=(), confidence=Confidence.PROBABLE)


def observation() -> ReconObservation:
    return ReconObservation(
        http=HttpObservation(
            url="https://example.com/",
            status_code=200,
            headers=(("server", "nginx/1.18.0"),),
            content=b"",
            redirect_urls=(),
            tls=None,
        ),
        cookies=(),
    )


def finding(
    component: Component = NGINX,
    *,
    kev: bool | None = False,
    epss: float | None = 0.5,
    confidence: Confidence = Confidence.PROBABLE,
) -> CVEFinding:
    return CVEFinding(
        cve_id="CVE-2026-0001",
        description="Fixture synthétique",
        component=component,
        severity=Severity.HIGH,
        priority=575,
        cvss=7.5,
        kev=kev,
        epss=epss,
        confidence=confidence,
    )


def scan_with(monkeypatch, assessment: CVEAssessment, *extra: str):
    async def fake_collect(*args, **kwargs):
        return CrawlResult((observation(),))

    seen: dict[str, bool] = {}

    async def fake_assess(components, *, allow_stale, api_key):
        seen["allow_stale"] = allow_stale
        return assessment

    monkeypatch.setattr("patchwork.cli._collect", fake_collect)
    monkeypatch.setattr("patchwork.cli._assess", fake_assess)
    result = runner.invoke(
        app,
        ["scan", "https://example.com", "--i-am-authorized", "--check-cve", *extra],
    )
    return result, seen


def test_check_cve_shows_the_finding_confidence(monkeypatch) -> None:
    assessment = CVEAssessment(findings=(finding(),), assessed=(NGINX,))

    result, _ = scan_with(monkeypatch, assessment)

    assert result.exit_code == 0
    assert "confidence: probable" in result.output
    assert "to be verified manually" not in result.output


def test_check_cve_flags_possible_findings_as_needing_manual_verification(monkeypatch) -> None:
    possible = Component("nginx", "1.18.0", (), Confidence.POSSIBLE)
    assessment = CVEAssessment(
        findings=(finding(possible, confidence=Confidence.POSSIBLE),), assessed=(possible,)
    )

    result, _ = scan_with(monkeypatch, assessment)

    assert "confidence: possible (to be verified manually)" in result.output


def test_check_cve_kev_outage_is_explicit_and_keeps_the_results(monkeypatch) -> None:
    assessment = CVEAssessment(
        findings=(finding(kev=None),), assessed=(NGINX,), kev_available=False
    )

    result, _ = scan_with(monkeypatch, assessment)

    assert result.exit_code == 0
    assert "CVE-2026-0001" in result.output
    assert "KEV unavailable" in result.output
    assert "priority 575 (incomplete)" in result.output
    assert "Warning: CISA KEV unavailable" in result.output
    assert "not listed in KEV" not in result.output


def test_check_cve_epss_outage_is_explicit_and_keeps_the_results(monkeypatch) -> None:
    assessment = CVEAssessment(
        findings=(finding(epss=None),), assessed=(NGINX,), epss_available=False
    )

    result, _ = scan_with(monkeypatch, assessment)

    assert result.exit_code == 0
    assert "EPSS unavailable" in result.output
    assert "EPSS unknown" not in result.output
    assert "Warning: FIRST EPSS unavailable" in result.output


def test_check_cve_partial_nvd_outage_prints_results_then_fails_with_code_3(monkeypatch) -> None:
    assessment = CVEAssessment(findings=(finding(),), assessed=(NGINX,), unassessed=(PHP,))

    result, _ = scan_with(monkeypatch, assessment)

    assert result.exit_code == 3
    assert "CVE-2026-0001" in result.output
    assert "NVD unavailable for: php 7.4.3" in result.output
    assert "were not assessed" in result.output


def test_check_cve_incomplete_nvd_result_is_reported_as_incomplete_with_code_3(
    monkeypatch,
) -> None:
    assessment = CVEAssessment(
        findings=(finding(),), assessed=(NGINX,), unassessed=(PHP,), incomplete=(PHP,)
    )

    result, _ = scan_with(monkeypatch, assessment)

    assert result.exit_code == 3
    assert "CVE-2026-0001" in result.output
    assert "NVD: incomplete result for: php 7.4.3" in result.output
    assert "were not assessed" in result.output
    assert "NVD unavailable for" not in result.output


def test_check_cve_separates_unreachable_and_incomplete_nvd_components(monkeypatch) -> None:
    assessment = CVEAssessment(
        findings=(),
        assessed=(NGINX,),
        unassessed=(PHP, DRUPAL),
        incomplete=(DRUPAL,),
    )

    result, _ = scan_with(monkeypatch, assessment)

    assert result.exit_code == 3
    assert "NVD unavailable for: php 7.4.3" in result.output
    assert "NVD: incomplete result for: drupal 9.0.0" in result.output


def test_check_cve_with_only_incomplete_nvd_results_fails_without_blaming_the_network(
    monkeypatch,
) -> None:
    assessment = CVEAssessment(findings=(), unassessed=(NGINX,), incomplete=(NGINX,))

    result, _ = scan_with(monkeypatch, assessment)

    assert result.exit_code == 3
    assert "incomplete or inconsistent" in result.output
    assert "No applicable CVE was found" not in result.output


def test_check_cve_without_any_nvd_data_fails_and_suggests_the_stale_option(monkeypatch) -> None:
    assessment = CVEAssessment(findings=(), unassessed=(NGINX,))

    result, _ = scan_with(monkeypatch, assessment)

    assert result.exit_code == 3
    assert "no NVD data available" in result.output
    assert "--allow-stale-cache" in result.output
    assert "No applicable CVE was found" not in result.output


def test_check_cve_without_any_nvd_data_even_stale_says_so(monkeypatch) -> None:
    assessment = CVEAssessment(findings=(), unassessed=(NGINX,))

    result, seen = scan_with(monkeypatch, assessment, "--allow-stale-cache")

    assert seen["allow_stale"] is True
    assert result.exit_code == 3
    assert "No cached data is available either" in result.output


def test_check_cve_marks_stale_data_and_never_presents_it_as_fresh(monkeypatch) -> None:
    # 2026-12-02 12:00 UTC
    assessment = CVEAssessment(
        findings=(finding(),),
        assessed=(NGINX,),
        stale_sources={"nvd": 1_796_212_800.0, "kev": 1_796_212_800.0},
    )

    result, seen = scan_with(monkeypatch, assessment, "--allow-stale-cache")

    assert seen["allow_stale"] is True
    assert result.exit_code == 0
    assert "stale data: kev, nvd" in result.output
    assert "Warning: stale NVD data (fetched on 2026-12-02 12:00 UTC)" in (result.output)
    assert "Warning: stale KEV data" in result.output


def test_fresh_data_carries_no_stale_marker(monkeypatch) -> None:
    result, _ = scan_with(monkeypatch, CVEAssessment(findings=(finding(),), assessed=(NGINX,)))

    assert "stale" not in result.output
    assert "Warning" not in result.output


def test_allow_stale_cache_requires_check_cve() -> None:
    result = runner.invoke(
        app, ["scan", "https://example.com", "--i-am-authorized", "--allow-stale-cache"]
    )

    assert result.exit_code == 2
    assert "--check-cve" in result.output


# --- Erreurs de page pendant le crawl ---------------------------------------------------------


def scan_crawl(monkeypatch, crawl_result: CrawlResult, *extra: str):
    async def fake_collect(*args, **kwargs):
        return crawl_result

    monkeypatch.setattr("patchwork.cli._collect", fake_collect)
    return runner.invoke(app, ["scan", "https://example.com", "--i-am-authorized", *extra])


def test_page_errors_are_reported_without_losing_the_scan(monkeypatch) -> None:
    result = scan_crawl(
        monkeypatch,
        CrawlResult(
            (observation(),),
            (CrawlError("https://example.com/redir", "The redirect contains an invalid URL."),),
        ),
    )

    assert result.exit_code == 0
    assert "1 page(s) explored." in result.output
    assert "nginx - 1.18.0" in result.output
    assert (
        "Warning: page not explored https://example.com/redir: "
        "The redirect contains an invalid URL." in result.output
    )
    assert "results are partial" not in result.output


def test_a_page_that_was_only_partly_analyzed_is_not_called_unexplored(monkeypatch) -> None:
    page = observation()
    error = CrawlError(page.http.url, "This page was only partly analyzed.", fatal=True)

    result = scan_crawl(monkeypatch, CrawlResult((page,), (error,)))

    assert result.exit_code == 3
    assert f"Warning: page partly explored {page.http.url}: {error.message}" in result.output
    assert "not explored" not in result.output


def test_interrupted_crawl_keeps_the_results_but_exits_with_code_3(monkeypatch) -> None:
    result = scan_crawl(
        monkeypatch,
        CrawlResult(
            (observation(),),
            (
                CrawlError(
                    "https://example.com/b",
                    "The target is still unreachable after three attempts.",
                    fatal=True,
                ),
            ),
        ),
    )

    assert result.exit_code == 3
    assert "nginx - 1.18.0" in result.output
    assert "page not explored https://example.com/b" in result.output
    assert "the results are partial" in result.output


def test_interrupted_crawl_still_exits_with_code_3_without_component(monkeypatch) -> None:
    empty_page = ReconObservation(
        http=HttpObservation("https://example.com/", 200, (), b"", (), None), cookies=()
    )
    result = scan_crawl(
        monkeypatch,
        CrawlResult(
            (empty_page,),
            (
                CrawlError(
                    "https://example.com/a",
                    "The target is still unreachable after three attempts.",
                    True,
                ),
            ),
        ),
    )

    assert result.exit_code == 3
    assert "No technology detected." in result.output


def test_interrupted_crawl_still_runs_the_cve_stage_before_failing(monkeypatch) -> None:
    async def fake_assess(components, *, allow_stale, api_key):
        return CVEAssessment(findings=(), assessed=(NGINX,))

    monkeypatch.setattr("patchwork.cli._assess", fake_assess)
    result = scan_crawl(
        monkeypatch,
        CrawlResult(
            (observation(),),
            (
                CrawlError(
                    "https://example.com/a",
                    "The target is still unreachable after three attempts.",
                    True,
                ),
            ),
        ),
        "--check-cve",
    )

    assert result.exit_code == 3
    assert "No applicable CVE was found" in result.output


def test_unresolvable_target_fails_the_scan_with_an_error_message(monkeypatch) -> None:
    async def unresolvable(self, host: str, port: int) -> tuple[str, ...]:
        raise InvalidTargetError(f"Cannot resolve the host {host!r}.")

    monkeypatch.setattr("patchwork.safety.policy.HostResolver.resolve", unresolvable)

    result = runner.invoke(app, ["scan", "https://hote-inconnu.test", "--i-am-authorized"])

    assert result.exit_code == 3
    assert "Reconnaissance failed" in result.output
    assert "Cannot resolve the host 'hote-inconnu.test'" in result.output
    assert "page(s) explored" not in result.output


@pytest.mark.parametrize(
    "address",
    [
        "169.254.169.254",
        "100.100.100.200",
        "192.0.0.192",
        "[fd00:ec2::254]",
        "[fd20:ce::254]",
        "[fd00:c1::a9fe:a9fe]",
        "[fd00:42::42]",
        "[::ffff:0:a9fe:a9fe]",
        "[64:ff9b:1:a9fe:a9:fe00::]",
    ],
)
def test_allow_private_does_not_unlock_the_cloud_metadata_address(monkeypatch, address) -> None:
    def no_network(*args, **kwargs):
        raise AssertionError("aucune requête réseau ne doit partir")

    monkeypatch.setattr("httpx.AsyncHTTPTransport.handle_async_request", no_network)

    result = runner.invoke(
        app, ["scan", f"http://{address}", "--i-am-authorized", "--allow-private"]
    )

    assert result.exit_code == 3
    assert "Reconnaissance failed" in result.output
    assert address.strip("[]") in result.output
    assert "--allow-private does not" in result.output
    assert "page(s) explored" not in result.output
