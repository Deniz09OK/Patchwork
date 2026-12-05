import sqlite3

from typer.testing import CliRunner

from patchwork.cli import app
from patchwork.models import (
    Component,
    Confidence,
    CVEFinding,
    HttpObservation,
    ReconObservation,
    Severity,
)
from patchwork.safety.errors import InvalidTargetError

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0
    assert "patchwork 0.1.0" in result.output


def test_scan_requires_explicit_authorization() -> None:
    result = runner.invoke(app, ["scan", "https://example.com"])

    assert result.exit_code == 2
    assert "--i-am-authorized" in result.output
    assert "Un scan non autorisé peut être illégal" in result.output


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
        return (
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
    assert "1 page(s) explorée(s)" in result.output
    assert "nginx — 1.18.0 — confiance : probable" in result.output


def test_scan_without_detected_component_says_so(monkeypatch) -> None:
    async def fake_collect(*args, **kwargs):
        return ()

    monkeypatch.setattr("patchwork.cli._collect", fake_collect)
    result = runner.invoke(app, ["scan", "https://example.com", "--i-am-authorized"])

    assert result.exit_code == 0
    assert "Aucune technologie détectée" in result.output


def test_scan_reports_reconnaissance_errors(monkeypatch) -> None:
    async def fail_collect(*args, **kwargs):
        raise InvalidTargetError("URL invalide")

    monkeypatch.setattr("patchwork.cli._collect", fail_collect)
    result = runner.invoke(app, ["scan", "invalid", "--i-am-authorized"])

    assert result.exit_code == 3
    assert "Échec de la reconnaissance : URL invalide" in result.output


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
        return (observation,)

    async def fake_assess(components):
        assert components[0].name == component.name
        assert components[0].version == component.version
        return (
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
        return (observation,)

    async def fake_assess(components):
        return ()

    monkeypatch.setattr("patchwork.cli._collect", fake_collect)
    monkeypatch.setattr("patchwork.cli._assess", fake_assess)
    result = runner.invoke(
        app,
        ["scan", "https://example.com", "--i-am-authorized", "--check-cve"],
    )

    assert result.exit_code == 0
    assert "Aucune CVE applicable" in result.output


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
        return (observation,)

    async def corrupted_cache(components):
        raise sqlite3.DatabaseError("file is not a database")

    monkeypatch.setattr("patchwork.cli._collect", fake_collect)
    monkeypatch.setattr("patchwork.cli._assess", corrupted_cache)
    result = runner.invoke(
        app,
        ["scan", "https://example.com", "--i-am-authorized", "--check-cve"],
    )

    assert result.exit_code == 3
    assert "cache local" in result.output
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
        return (observation,)

    monkeypatch.setattr("patchwork.cli._collect", fake_collect)
    monkeypatch.setattr("patchwork.cli.CACHE_PATH", corrupted)
    result = runner.invoke(
        app,
        ["scan", "https://example.com", "--i-am-authorized", "--check-cve"],
    )

    assert result.exit_code == 3
    assert "Échec de la corrélation CVE" in result.output
    assert "Traceback" not in result.output
