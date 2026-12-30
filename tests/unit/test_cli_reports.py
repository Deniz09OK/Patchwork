"""Intégration CLI des rapports : options, codes de sortie, écriture sûre."""

import errno
import json
import os
import re
import sqlite3
from dataclasses import replace
from pathlib import Path

import pytest
from typer.testing import CliRunner

import patchwork
from patchwork.cli import app
from patchwork.cve.service import CVEAssessment
from patchwork.models import (
    Confidence,
    CVEFinding,
    HttpObservation,
    ReconObservation,
    Severity,
)
from patchwork.recon.crawler import CrawlError, CrawlResult
from patchwork.remediation.engine import KnowledgeBaseError, RemediationEngine
from patchwork.remediation.loader import default_knowledge_root
from patchwork.report.files import ReportFormat, ReportOutputError, prepare

runner = CliRunner()
BASE = ["scan", "https://lab.example", "--i-am-authorized"]
NAMES = ("patchwork-report.json", "patchwork-report.md", "patchwork-report.html")
HOW_TO_READ_THE_FIXES = "To read the fixes that Patchwork knows, run again with --format html."
PAGE = (
    b'<html><head><script src="/js/jquery-3.4.1.min.js?ver=1&token=SECRET"></script></head></html>'
)


def observation() -> ReconObservation:
    return ReconObservation(
        http=HttpObservation(
            url="https://lab.example/",
            status_code=200,
            headers=(("server", "nginx/1.18.0"),),
            content=PAGE,
            redirect_urls=(),
            tls=None,
        ),
        cookies=(),
    )


class Scan:
    """Remplace la collecte et la corrélation : aucun accès réseau."""

    def __init__(
        self, monkeypatch, *, crawl=None, ratings=(("CVE-2021-23017", 9.8, Severity.CRITICAL),)
    ):
        self.collect_calls = 0
        self.assess_calls = 0
        self.crawl = crawl or CrawlResult((observation(),))
        self.ratings = ratings
        self.assessment_factory = self.default_assessment

        async def fake_collect(*args, **kwargs):
            self.collect_calls += 1
            if isinstance(self.crawl, Exception):
                raise self.crawl
            return self.crawl

        async def fake_assess(components, *, allow_stale, api_key):
            self.assess_calls += 1
            return self.assessment_factory(components)

        monkeypatch.setattr("patchwork.cli._collect", fake_collect)
        monkeypatch.setattr("patchwork.cli._assess", fake_assess)

    def default_assessment(self, components) -> CVEAssessment:
        by_name = {component.name: component for component in components}
        findings = tuple(
            CVEFinding(
                cve_id=cve_id,
                description=f"Description de {cve_id}.",
                component=by_name["nginx"] if index == 0 else by_name["jquery"],
                severity=severity,
                priority=int((score or 0) * 10),
                cvss=score,
                kev=False,
                epss=0.1,
                confidence=Confidence.PROBABLE,
            )
            for index, (cve_id, score, severity) in enumerate(self.ratings)
        )
        return CVEAssessment(findings=findings, assessed=tuple(components))


@pytest.fixture
def scan(monkeypatch, tmp_path) -> Scan:
    monkeypatch.chdir(tmp_path)
    return Scan(monkeypatch)


def listing(directory: Path) -> list[str]:
    return sorted(path.name for path in directory.iterdir())


def run(*arguments: str, base=None):
    return runner.invoke(app, [*(base or BASE), *arguments])


# --- Sans option de rapport ------------------------------------------


def test_without_format_no_file_is_created_and_console_is_unchanged(scan, tmp_path) -> None:
    plain = run("--check-cve")

    assert plain.exit_code == 0
    assert listing(tmp_path) == []
    assert "nginx - 1.18.0 - confidence: probable" in plain.stdout
    assert "CVE-2021-23017" in plain.stdout


def test_console_output_is_identical_with_or_without_reports(scan, tmp_path) -> None:
    without = run("--check-cve")
    with_reports = run("--check-cve", "--format", "json", "--output", str(tmp_path / "out"))

    assert with_reports.exit_code == 0
    assert with_reports.stdout == without.stdout
    assert "Report written:" in with_reports.stderr
    assert "Report written:" not in without.stderr


def test_after_the_cves_the_scan_says_how_to_read_the_fixes(scan) -> None:
    shown = run("--check-cve", "--fail-on", "low")

    assert shown.exit_code == 1  # the sentence changes neither the code nor the standard output
    assert shown.stderr.splitlines()[-1] == HOW_TO_READ_THE_FIXES
    assert HOW_TO_READ_THE_FIXES not in shown.stdout


@pytest.mark.parametrize(
    ("ratings", "arguments"),
    [
        ((), ["--check-cve"]),  # no CVE
        ((("CVE-2021-23017", 9.8, Severity.CRITICAL),), ["--check-cve", "--format", "json"]),
        ((("CVE-2021-23017", 9.8, Severity.CRITICAL),), []),  # the CVEs are not checked
    ],
    ids=["no CVE", "a report", "not checked"],
)
def test_nothing_else_makes_the_scan_speak_of_the_fixes(scan, ratings, arguments) -> None:
    scan.ratings = ratings

    result = run(*arguments)

    assert result.exit_code == 0 and HOW_TO_READ_THE_FIXES not in result.output


# --- Formats, noms et dossier ------------------------------------------


@pytest.mark.parametrize(
    ("formats", "expected"),
    [
        (["json"], ["patchwork-report.json"]),
        (["markdown"], ["patchwork-report.md"]),
        (["html"], ["patchwork-report.html"]),
        (["json", "markdown", "html"], sorted(NAMES)),
        (["html", "json", "html", "json"], ["patchwork-report.html", "patchwork-report.json"]),
    ],
)
def test_repeatable_format_option_writes_fixed_file_names(
    scan, tmp_path, formats, expected
) -> None:
    arguments = [item for name in formats for item in ("--format", name)]

    result = run("--output", str(tmp_path / "out"), *arguments)

    assert result.exit_code == 0
    assert listing(tmp_path / "out") == expected
    assert result.stderr.count("Report written:") == len(expected)


def test_file_names_do_not_depend_on_the_target(scan, tmp_path) -> None:
    first = run("--format", "json", "--output", str(tmp_path / "a"))
    second = run(
        "--format",
        "json",
        "--output",
        str(tmp_path / "b"),
        base=["scan", "https://autre.example:8443/x?y=z", "--i-am-authorized"],
    )

    assert first.exit_code == second.exit_code == 0
    assert listing(tmp_path / "a") == listing(tmp_path / "b") == ["patchwork-report.json"]


def test_output_directory_is_created_and_defaults_to_the_current_directory(scan, tmp_path) -> None:
    nested = tmp_path / "x" / "y" / "z"

    assert run("--format", "json", "--output", str(nested)).exit_code == 0
    assert run("--format", "markdown").exit_code == 0

    assert listing(nested) == ["patchwork-report.json"]
    assert (tmp_path / "patchwork-report.md").is_file()


def test_files_are_utf8_lf_and_leave_no_temporary_file(scan, tmp_path) -> None:
    out = tmp_path / "out"

    run(
        "--check-cve",
        "--format",
        "json",
        "--format",
        "markdown",
        "--format",
        "html",
        "--output",
        str(out),
    )

    for name in NAMES:
        raw = (out / name).read_bytes()
        raw.decode("utf-8")
        assert b"\r" not in raw and not raw.startswith(b"\xef\xbb\xbf")
        assert raw.endswith(b"\n") and not raw.endswith(b"\n\n")
    assert listing(out) == sorted(NAMES)  # aucun .tmp


# --- Combinaisons invalides (code 2) ------------------------------------------


@pytest.mark.parametrize(
    "arguments",
    [
        ["--output", "dossier"],
        ["--force"],
        ["--fail-on", "high"],
        ["--format", "pdf"],
        ["--fail-on", "info"],
        ["--fail-on", "none", "--check-cve"],
        ["--fail-on", "unknown", "--check-cve"],
    ],
)
def test_invalid_option_combinations_are_usage_errors(scan, tmp_path, arguments) -> None:
    result = run(*arguments)

    assert result.exit_code == 2
    assert scan.collect_calls == 0  # aucune requête n'est envoyée
    assert listing(tmp_path) == []


def test_usage_messages_explain_the_problem(scan) -> None:
    assert "--output and --force only make sense with --format" in run("--force").output
    assert "--fail-on only makes sense with --check-cve" in run("--fail-on", "low").output


def test_authorization_is_still_required_first(scan) -> None:
    result = runner.invoke(app, ["scan", "https://lab.example", "--format", "json"])

    assert result.exit_code == 2
    assert scan.collect_calls == 0


# --- Écrasement ------------------------------------------


def test_existing_files_are_never_overwritten_by_default_and_nothing_is_scanned(
    scan, tmp_path
) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / NAMES[2]).write_text("ancien contenu", encoding="utf-8")

    result = run("--format", "json", "--format", "html", "--output", str(out))

    assert result.exit_code == 2
    assert "already exists" in result.output and "--force" in result.output
    assert scan.collect_calls == 0
    assert (out / NAMES[2]).read_text(encoding="utf-8") == "ancien contenu"
    assert listing(out) == [NAMES[2]]  # même le JSON n'a pas été créé


def test_force_replaces_existing_files(scan, tmp_path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    for name in NAMES:
        (out / name).write_text("ancien", encoding="utf-8")

    result = run(
        "--format", "json", "--format", "markdown", "--format", "html",
        "--output", str(out), "--force",
    )  # fmt: skip

    assert result.exit_code == 0
    assert all((out / name).read_text(encoding="utf-8") != "ancien" for name in NAMES)
    assert listing(out) == sorted(NAMES)


@pytest.mark.parametrize("kind", ["file", "directory"])
def test_unusable_destinations_are_refused_before_scanning(scan, tmp_path, kind) -> None:
    if kind == "file":
        target = tmp_path / "pas-un-dossier"
        target.write_text("x", encoding="utf-8")
        arguments = ["--output", str(target)]
    else:
        (tmp_path / "out" / NAMES[0]).mkdir(parents=True)
        arguments = ["--output", str(tmp_path / "out")]

    result = run("--format", "json", "--force", *arguments)

    assert result.exit_code == 2
    assert scan.collect_calls == 0


@pytest.mark.parametrize("directory", [Path(patchwork.__file__).parent, default_knowledge_root()])
def test_the_code_and_the_knowledge_base_are_never_report_destinations(scan, directory) -> None:
    before = sorted(path.name for path in directory.iterdir())

    result = run("--format", "json", "--output", str(directory))

    assert result.exit_code == 2
    assert "belongs to the code or to the knowledge base" in result.output
    assert sorted(path.name for path in directory.iterdir()) == before


def test_a_folder_that_refuses_writing_is_refused_before_scanning(scan, protected_folder) -> None:
    result = run("--format", "json", "--output", str(protected_folder))

    assert result.exit_code == 2
    assert f"Cannot write the reports to {protected_folder}: " in result.output
    assert "Errno" not in result.output and "WinError" not in result.output
    assert scan.collect_calls == 0
    assert listing(protected_folder) == []


def test_the_check_of_the_folder_leaves_nothing(tmp_path) -> None:
    prepare([ReportFormat.JSON], tmp_path, force=False)
    prepare([ReportFormat.JSON], tmp_path / "later", force=False)

    assert listing(tmp_path) == []  # no temporary file, and no folder before the reports


SYSTEM_ERRORS = {
    "forbidden folder": PermissionError(errno.EACCES, "Permission denied"),
    "too long name": OSError(errno.ENAMETOOLONG, "File name too long"),
    "link of another account": PermissionError(errno.EPERM, "Operation not permitted"),
}


@pytest.mark.parametrize("place", ["folder", "report"])
@pytest.mark.parametrize("name", SYSTEM_ERRORS)
def test_an_answer_of_the_system_that_is_not_an_absence_refuses_the_destination(
    scan, tmp_path, monkeypatch, name, place
) -> None:
    out = tmp_path / "out"
    out.mkdir()
    refused = out if place == "folder" else out / NAMES[0]
    real = Path.stat

    def stat(path, *arguments, **options):
        if path == refused:
            raise SYSTEM_ERRORS[name]
        return real(path, *arguments, **options)

    with monkeypatch.context() as patched:
        patched.setattr(Path, "stat", stat)
        result = run("--format", "json", "--force", "--output", str(out))

    assert result.exit_code == 2 and scan.collect_calls == 0
    reason = SYSTEM_ERRORS[name].strerror
    assert f"Cannot write the reports to {refused}: {reason}." in result.output


@pytest.mark.parametrize("error", [OSError(errno.EIO, "Input/output error"), RuntimeError("Loop.")])
def test_a_path_that_cannot_be_resolved_refuses_the_destination(
    scan, tmp_path, monkeypatch, error
) -> None:
    real = Path.resolve

    def resolve(path, *arguments, **options):
        if path == tmp_path / "out":
            raise error
        return real(path, *arguments, **options)

    with monkeypatch.context() as patched:
        patched.setattr(Path, "resolve", resolve)
        result = run("--format", "json", "--output", str(tmp_path / "out"))

    assert result.exit_code == 2 and scan.collect_calls == 0
    assert re.search(
        r"Cannot write the reports to .*: (Input/output error|Loop)\.\n", result.output
    )


def test_links_in_a_loop_refuse_the_destination(scan, tmp_path) -> None:
    loop = tmp_path / "loop"
    try:
        loop.symlink_to(loop)
    except OSError:
        pytest.skip("this account cannot create a link")

    result = run("--format", "json", "--output", str(loop))

    assert result.exit_code == 2 and scan.collect_calls == 0
    assert f"Cannot write the reports to {loop}: " in result.output


def test_a_name_that_the_system_finds_too_long_is_a_clean_error(scan, tmp_path) -> None:
    result = run("--format", "json", "--output", str(tmp_path / ("n" * 300)))

    # Before the scan on Linux. Windows only says it when the folder is created.
    assert (result.exit_code, scan.collect_calls) in {(2, 0), (3, 1)}
    assert "Cannot write" in result.output or "Could not write" in result.output
    assert isinstance(result.exception, SystemExit)
    assert listing(tmp_path) == []


def test_the_home_folder_can_be_written_with_a_tilde(scan, tmp_path, monkeypatch) -> None:
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))

    result = run("--format", "json", "--output", "~/reports")

    assert result.exit_code == 0
    assert listing(home / "reports") == [NAMES[0]]
    assert listing(tmp_path) == ["home"]  # no folder named "~"


def test_an_unknown_home_folder_refuses_the_destination(monkeypatch) -> None:
    def unknown(path):
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(Path, "expanduser", unknown)

    with pytest.raises(ReportOutputError, match="Could not determine home directory\\.$"):
        prepare([ReportFormat.JSON], Path("~nobody/reports"), force=False)


# --- Erreurs d'écriture (code 3) ------------------------------------------


def test_permission_error_is_a_clean_failure_without_leftovers(scan, tmp_path, monkeypatch) -> None:
    out = tmp_path / "out"

    def refuse(source, destination):
        raise PermissionError(13, "Permission denied", str(destination))

    monkeypatch.setattr(os, "replace", refuse)

    result = run("--format", "json", "--format", "html", "--output", str(out))

    assert result.exit_code == 3
    assert "Could not write the report" in result.output
    assert "Traceback" not in result.output
    assert isinstance(result.exception, SystemExit)
    assert listing(out) == []  # ni rapport ni fichier temporaire


def test_failure_on_the_second_file_removes_the_first_one(scan, tmp_path, monkeypatch) -> None:
    out = tmp_path / "out"
    real_replace = os.replace
    calls = []

    def fail_second(source, destination):
        calls.append(destination)
        if len(calls) == 2:
            raise OSError(28, "No space left on device", str(destination))
        real_replace(source, destination)

    monkeypatch.setattr(os, "replace", fail_second)

    result = run("--format", "json", "--format", "markdown", "--output", str(out))

    assert result.exit_code == 3
    assert listing(out) == []


def test_failed_forced_write_keeps_the_previous_report_intact(scan, tmp_path, monkeypatch) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / NAMES[0]).write_text("rapport précédent", encoding="utf-8")

    def refuse(source, destination):
        raise PermissionError(13, "Permission denied", str(destination))

    monkeypatch.setattr(os, "replace", refuse)

    result = run("--format", "json", "--output", str(out), "--force")

    assert result.exit_code == 3
    assert (out / NAMES[0]).read_text(encoding="utf-8") == "rapport précédent"
    assert listing(out) == [NAMES[0]]


def test_invalid_output_path_is_a_clean_failure(scan, tmp_path) -> None:
    blocker = tmp_path / "fichier"
    blocker.write_text("x", encoding="utf-8")

    result = run("--format", "json", "--output", str(blocker / "sous-dossier"))

    assert result.exit_code == 3
    assert "Could not write the report" in result.output
    assert "Traceback" not in result.output


def test_a_file_appearing_after_the_check_is_never_overwritten(tmp_path) -> None:
    from patchwork.report.files import ReportFormat, ReportWriteError, prepare, write_reports
    from patchwork.report.model import Report

    plan = prepare([ReportFormat.JSON], tmp_path, force=False)
    (tmp_path / NAMES[0]).write_text("apparu entre-temps", encoding="utf-8")
    report = Report.model_validate(json.loads(_minimal_json()))

    with pytest.raises(ReportWriteError, match="already exists"):
        write_reports(report, plan)

    assert (tmp_path / NAMES[0]).read_text(encoding="utf-8") == "apparu entre-temps"
    assert listing(tmp_path) == [NAMES[0]]


def _minimal_json() -> str:
    from patchwork.report.build import build_report
    from patchwork.report.export import render_json
    from tests.unit import report_cases as cases

    return render_json(
        build_report(
            engine=cases.engine(), clock=cases.clock, tool_version="0.1.0", **cases.minimal()
        )
    )


def test_unusable_knowledge_base_stops_before_the_scan(scan, tmp_path, monkeypatch) -> None:
    def broken(*args, **kwargs):
        raise KnowledgeBaseError("Invalid remediation knowledge base (1 error(s)): x")

    monkeypatch.setattr(RemediationEngine, "from_knowledge_base", classmethod(broken))

    result = run("--format", "json", "--output", str(tmp_path / "out"))

    assert result.exit_code == 3
    assert "Unusable remediation knowledge base" in result.output
    assert scan.collect_calls == 0
    assert not (tmp_path / "out").exists()


# --- --fail-on et codes de sortie ------------------------------------------

THREE = (
    ("CVE-2021-23017", 9.8, Severity.CRITICAL),
    ("CVE-2020-11023", 7.5, Severity.HIGH),
    ("CVE-2099-0001", None, Severity.INFO),
)


@pytest.mark.parametrize(
    ("threshold", "code"),
    [("low", 1), ("medium", 1), ("high", 1), ("critical", 1)],
)
def test_fail_on_exits_with_1_when_the_threshold_is_reached(
    scan, tmp_path, threshold, code
) -> None:
    scan.ratings = THREE

    result = run(
        "--check-cve", "--fail-on", threshold, "--format", "json", "--output", str(tmp_path / "o")
    )

    assert result.exit_code == code
    assert (tmp_path / "o" / NAMES[0]).is_file()  # les rapports sont générés avant de sortir


@pytest.mark.parametrize(
    ("ratings", "threshold", "code"),
    [
        ((("CVE-2020-11023", 7.5, Severity.HIGH),), "critical", 0),
        ((("CVE-2020-11023", 7.5, Severity.HIGH),), "high", 1),
        ((("CVE-2020-11023", 7.5, Severity.HIGH),), "medium", 1),
        ((("CVE-2099-0001", 3.9, Severity.LOW),), "medium", 0),
        ((("CVE-2099-0001", 3.9, Severity.LOW),), "low", 1),
        ((("CVE-2099-0001", 4.0, Severity.MEDIUM),), "medium", 1),
        ((("CVE-2099-0001", 8.9, Severity.HIGH),), "critical", 0),
        ((("CVE-2099-0001", 9.0, Severity.CRITICAL),), "critical", 1),
        # CVSS absent ou nul : jamais traité comme critique.
        ((("CVE-2099-0001", None, Severity.INFO),), "low", 0),
        ((("CVE-2099-0001", None, Severity.CRITICAL),), "low", 0),
        ((("CVE-2099-0001", 0.0, Severity.INFO),), "low", 0),
        ((), "low", 0),
    ],
)
def test_fail_on_threshold_order(scan, ratings, threshold, code) -> None:
    scan.ratings = ratings

    assert run("--check-cve", "--fail-on", threshold).exit_code == code


def test_fail_on_never_counts_a_cve_to_be_verified(scan) -> None:
    scan.ratings = THREE
    counted: set[str] = set()

    def assessment(components):
        base = scan.default_assessment(components)
        findings = tuple(
            item
            if item.cve_id in counted
            else replace(item, confidence=Confidence.POSSIBLE, to_verify=("A reason",))
            for item in base.findings
        )
        return replace(base, findings=findings)

    scan.assessment_factory = assessment

    assert run("--check-cve", "--fail-on", "low").exit_code == 0
    counted.add("CVE-2020-11023")  # high
    assert run("--check-cve", "--fail-on", "high").exit_code == 1
    assert run("--check-cve", "--fail-on", "critical").exit_code == 0


def test_the_terminal_gives_the_reason_to_verify_and_no_invented_severity(scan) -> None:
    scan.ratings = (
        ("CVE-2021-23017", 9.8, Severity.CRITICAL),
        ("CVE-2099-0001", None, Severity.INFO),
    )

    def assessment(components):
        first, second = scan.default_assessment(components).findings
        first = replace(first, confidence=Confidence.POSSIBLE, to_verify=("A reason", "Another"))
        return CVEAssessment(findings=(second, first), assessed=tuple(components))

    scan.assessment_factory = assessment

    lines = [line for line in run("--check-cve").stdout.splitlines() if line.startswith("CVE-")]

    assert " - no CVSS score - priority 0 - " in lines[0] and "info" not in lines[0]
    assert lines[0].endswith(" - confidence: probable")
    assert " - critical - priority 98 - " in lines[1]
    assert lines[1].endswith(
        " - confidence: possible (to be verified manually) - A reason - Another"
    )


def test_fail_on_without_any_finding_or_component_succeeds(scan, monkeypatch) -> None:
    scan.crawl = CrawlResult(
        (ReconObservation(HttpObservation("https://lab.example/", 200, (), b"", (), None), ()),)
    )

    result = run("--check-cve", "--fail-on", "low")

    assert result.exit_code == 0
    assert scan.assess_calls == 0
    assert "No technology detected." in result.stdout


def test_incomplete_scan_has_priority_over_the_threshold_and_still_writes_reports(
    scan, tmp_path
) -> None:
    scan.ratings = THREE
    scan.crawl = CrawlResult(
        (observation(),),
        (
            CrawlError(
                "https://lab.example/b",
                "The target is still unreachable after three attempts.",
                fatal=True,
            ),
        ),
    )

    result = run(
        "--check-cve", "--fail-on", "low", "--format", "json", "--output", str(tmp_path / "o")
    )

    data = json.loads((tmp_path / "o" / NAMES[0]).read_text(encoding="utf-8"))
    assert result.exit_code == 3
    assert data["scan"]["crawl_interrupted"] is True
    assert data["findings"]


def test_partial_correlation_has_priority_over_the_threshold(scan, tmp_path) -> None:
    scan.ratings = THREE

    def partial(components):
        base = scan.default_assessment(components)
        return CVEAssessment(
            findings=base.findings, assessed=components[:1], unassessed=components[1:]
        )

    scan.assessment_factory = partial

    result = run(
        "--check-cve", "--fail-on", "low", "--format", "json", "--output", str(tmp_path / "o")
    )

    data = json.loads((tmp_path / "o" / NAMES[0]).read_text(encoding="utf-8"))
    assert result.exit_code == 3
    assert data["cve_correlation"]["complete"] is False
    assert data["cve_correlation"]["unassessed_components"]


def test_total_nvd_outage_exits_3_and_documents_it_in_the_reports(scan, tmp_path) -> None:
    scan.assessment_factory = lambda components: CVEAssessment(
        findings=(), unassessed=tuple(components)
    )

    result = run(
        "--check-cve", "--fail-on", "low", "--format", "json", "--output", str(tmp_path / "o")
    )

    data = json.loads((tmp_path / "o" / NAMES[0]).read_text(encoding="utf-8"))
    assert result.exit_code == 3
    assert data["cve_correlation"]["sources"]["nvd"]["status"] == "unavailable"


@pytest.mark.parametrize("failure", ["sqlite", "http"])
def test_cve_stage_crash_exits_3_without_a_misleading_report(scan, tmp_path, failure) -> None:
    def crash(components):
        if failure == "sqlite":
            raise sqlite3.DatabaseError("file is not a database")
        raise ValueError("réponse illisible")

    scan.assessment_factory = crash

    result = run("--check-cve", "--format", "json", "--output", str(tmp_path / "o"))

    assert result.exit_code == 3
    assert not (tmp_path / "o").exists()


def test_reconnaissance_failure_exits_3_and_writes_nothing(scan, tmp_path) -> None:
    from patchwork.safety.errors import RepeatedConnectionError

    scan.crawl = RepeatedConnectionError("The target is still unreachable after three attempts.")

    result = run("--format", "json", "--output", str(tmp_path / "o"))

    assert result.exit_code == 3
    assert not (tmp_path / "o").exists()


def test_success_code_without_threshold_even_with_critical_findings(scan) -> None:
    scan.ratings = THREE

    assert run("--check-cve").exit_code == 0


# --- Cohérence console / fichiers ------------------------------------------


def test_console_summary_matches_the_three_files(scan, tmp_path) -> None:
    from html.parser import HTMLParser

    scan.ratings = (
        ("CVE-2021-23017", 9.8, Severity.CRITICAL),
        ("CVE-2020-11023", 7.5, Severity.HIGH),
    )
    out = tmp_path / "out"

    result = run(
        "--check-cve", "--format", "json", "--format", "markdown", "--format", "html",
        "--output", str(out),
    )  # fmt: skip
    data = json.loads((out / NAMES[0]).read_text(encoding="utf-8"))
    markdown = (out / NAMES[1]).read_text(encoding="utf-8")
    html = (out / NAMES[2]).read_text(encoding="utf-8")

    class Headings(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.items: list[str] = []
            self._on = False

        def handle_starttag(self, tag, attrs):
            self._on = tag == "h3"

        def handle_endtag(self, tag):
            self._on = False

        def handle_data(self, data):
            if self._on:
                self.items.append(data)

    headings = Headings()
    headings.feed(html)
    console_components = [
        line.split(" - ")[0:2] for line in result.stdout.splitlines() if " - confidence:" in line
        and not line.startswith("CVE-")
    ]  # fmt: skip
    console_cves = [
        line.split(" - ")[0] for line in result.stdout.splitlines() if line.startswith("CVE-")
    ]

    assert [[c["name"], c["version"]] for c in data["components"]] == sorted(console_components)
    assert [f["id"] for f in data["findings"]] == console_cves
    for component in data["components"]:
        heading = f"{component['name']} {component['version']}"
        assert f"### {heading}" in markdown and heading in headings.items
    for finding_id in console_cves:
        assert f"### {finding_id} on" in markdown
        assert any(item.startswith(f"{finding_id} on") for item in headings.items)
    assert data["tool"]["name"] == "patchwork"
    assert "SECRET" not in json.dumps(data) + markdown + html  # paramètre de requête retiré


def test_report_requested_with_check_cve_but_no_component_says_nothing_was_assessed(
    scan, tmp_path
) -> None:
    scan.crawl = CrawlResult(
        (ReconObservation(HttpObservation("https://lab.example/", 200, (), b"", (), None), ()),)
    )

    result = run("--check-cve", "--format", "json", "--output", str(tmp_path / "o"))
    data = json.loads((tmp_path / "o" / NAMES[0]).read_text(encoding="utf-8"))

    assert result.exit_code == 0
    assert data["cve_correlation"]["requested"] is True
    assert data["cve_correlation"]["complete"] is True
    assert {s["status"] for s in data["cve_correlation"]["sources"].values()} == {"not_queried"}
    assert data["findings"] == []


def test_report_without_check_cve_says_correlation_was_not_requested(scan, tmp_path) -> None:
    result = run("--format", "json", "--output", str(tmp_path / "o"))
    data = json.loads((tmp_path / "o" / NAMES[0]).read_text(encoding="utf-8"))

    assert result.exit_code == 0
    assert data["cve_correlation"]["requested"] is False
    assert {c["cve_check"] for c in data["components"]} == {"not_requested"}


def test_help_documents_the_report_options() -> None:
    import re

    result = runner.invoke(app, ["scan", "--help"])
    # En CI, rich colore l'aide et peut découper les noms d'options : on retire les séquences ANSI.
    text = re.sub(r"\[[0-9;]*m", "", result.output)

    for option in ("--format", "--output", "--force", "--fail-on"):
        assert option in text
