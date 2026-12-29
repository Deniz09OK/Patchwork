"""`scan --mode active-safe` : validation des arguments et refus de preuve, sans réseau."""

import re

import pytest
import typer
from typer.testing import CliRunner

import patchwork.cli as cli
from patchwork.active import ProbeRun
from patchwork.cli import app
from patchwork.recon.crawler import CrawlResult
from patchwork.safety.errors import InvalidTargetError, NonPublicAddressError
from patchwork.safety.verification import RefusalReason, VerificationRefused
from tests.unit import report_cases as cases

runner = CliRunner()
HOW_TO_READ_THE_FIXES = "To read the fixes that Patchwork knows, run again with --format html."
EXPOSED = (
    "Warning: 1 configuration exposure(s) confirmed. "
    "An observed exposure does not prove that it was exploited."
)


@pytest.fixture
def nothing_else_runs(monkeypatch) -> list[str]:
    """Toute reconnaissance ou sonde est une erreur : seul le refus de preuve doit se produire."""
    calls: list[str] = []

    async def collect(*args, **kwargs):
        calls.append("collect")
        raise AssertionError("aucune reconnaissance sans preuve")

    async def probes(*args, **kwargs):
        calls.append("probes")
        raise AssertionError("aucune sonde sans preuve")

    monkeypatch.setattr(cli, "_collect", collect)
    monkeypatch.setattr(cli, "run_probes", probes)
    return calls


@pytest.mark.parametrize(
    ("target", "origin"),
    [
        ("https://example.com", "https://example.com"),
        ("https://Example.COM:8443/app/page?x=1#top", "https://example.com:8443"),
        ("http://127.0.0.1:8080/a", "http://127.0.0.1:8080"),
        ("http://[::1]:8080/x", "http://[::1]:8080"),
        ("https://example.com:443/", "https://example.com"),
    ],
)
def test_the_origin_is_derived_from_the_target(target: str, origin: str) -> None:
    assert str(cli._origin_of(target)) == origin


@pytest.mark.parametrize(
    "target",
    [
        "ftp://example.com",
        "https://user:pw@example.com",
        "not a url",
        "https:///x",
        "",
        "example.com",
    ],
)
def test_an_invalid_target_is_a_usage_error_in_active_mode(target: str, nothing_else_runs) -> None:
    with pytest.raises(typer.Exit) as error:
        cli._origin_of(target)
    result = runner.invoke(
        app, ["scan", target, "--i-am-authorized", "--allow-private", "--mode", "active-safe"]
    )

    assert error.value.exit_code == 2 and result.exit_code == 2 and nothing_else_runs == []


@pytest.mark.parametrize(
    ("reason", "code"),
    [
        (RefusalReason.NO_CHALLENGE, 2),
        (RefusalReason.NOT_PROVEN, 2),
        (RefusalReason.EXPIRED, 2),
        (RefusalReason.INSECURE_SCHEME, 2),
        (RefusalReason.UNAVAILABLE, 3),
    ],
)
def test_a_refused_proof_stops_before_any_reconnaissance(
    monkeypatch, nothing_else_runs, reason, code
) -> None:
    async def refuse(store, origin, **options):
        raise VerificationRefused(reason)

    monkeypatch.setattr(cli, "verify_ownership", refuse)

    result = runner.invoke(
        app, ["scan", "https://lab.example", "--i-am-authorized", "--mode", "active-safe"]
    )

    assert result.exit_code == code and nothing_else_runs == []
    assert "Verification refused" in result.output


def test_a_non_public_address_asks_for_allow_private(monkeypatch, nothing_else_runs) -> None:
    async def refuse(store, origin, **options):
        raise NonPublicAddressError("privée")

    monkeypatch.setattr(cli, "verify_ownership", refuse)

    result = runner.invoke(
        app, ["scan", "https://lab.example", "--i-am-authorized", "--mode", "active-safe"]
    )

    assert result.exit_code == 2 and "--allow-private" in result.output and nothing_else_runs == []


def test_an_unreachable_target_during_verification_is_an_execution_error(
    monkeypatch, nothing_else_runs
) -> None:
    async def refuse(store, origin, **options):
        raise InvalidTargetError("host not found")

    monkeypatch.setattr(cli, "verify_ownership", refuse)

    result = runner.invoke(
        app, ["scan", "https://lab.example", "--i-am-authorized", "--mode", "active-safe"]
    )

    assert result.exit_code == 3 and nothing_else_runs == []


@pytest.mark.parametrize(
    ("git", "options", "told"),
    [
        (cases.EXPOSED_GIT, [], True),
        (cases.EXPOSED_GIT, ["--format", "html"], False),
        (cases.CLEAN_GIT, [], False),
    ],
    ids=["an exposure", "a report", "no exposure"],
)
def test_an_exposure_without_a_report_says_how_to_read_the_fixes(
    monkeypatch, tmp_path, git, options: list[str], told: bool
) -> None:
    async def collect(*args, **kwargs):
        return CrawlResult((cases.observation("https://lab.example/"),))

    async def probes(*args, **kwargs):
        return ProbeRun((git, cases.CLEAN_STATUS, cases.CLEAN_LISTING), ())

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "_obtain_proof", lambda *arguments: cases.proof())
    monkeypatch.setattr(cli, "_collect", collect)
    monkeypatch.setattr(cli, "run_probes", probes)

    result = runner.invoke(
        app, ["scan", "https://lab.example", "--i-am-authorized", "--mode", "active-safe", *options]
    )

    lines = result.stderr.splitlines()
    assert result.exit_code == 0
    assert (EXPOSED in lines) is (git is cases.EXPOSED_GIT)
    assert (lines[-1] == HOW_TO_READ_THE_FIXES) is told
    assert (HOW_TO_READ_THE_FIXES in result.output) is told


def test_the_mode_option_is_a_closed_choice_and_passive_by_default() -> None:
    bad = runner.invoke(
        app, ["scan", "https://lab.example", "--i-am-authorized", "--mode", "agressif"]
    )
    help_text = re.sub(r"\x1b\[[0-9;]*m", "", runner.invoke(app, ["scan", "--help"]).output)

    assert bad.exit_code == 2
    assert "--mode" in help_text and "--fail-on-exposure" in help_text
    assert [mode.value for mode in cli.ScanMode] == ["passive", "active-safe"]
    assert cli.ScanMode.PASSIVE.value == "passive"


def test_usage_errors_come_before_any_request(nothing_else_runs) -> None:
    for extra in (["--fail-on-exposure"], ["--output", "x"]):
        result = runner.invoke(app, ["scan", "https://lab.example", "--i-am-authorized", *extra])
        assert result.exit_code == 2
    assert nothing_else_runs == []
