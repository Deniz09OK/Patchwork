"""The settings in the commands: when they are read, their refusals, and a key that stays hidden."""

import functools
import os
import re
import sys
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from patchwork import cli
from patchwork.__main__ import main
from patchwork.ai.ollama import DEFAULT_MODEL
from patchwork.cli import app
from patchwork.cve.service import CVEService
from patchwork.settings import KNOWN_SETTINGS, TEMPLATE
from tests.fakes import RecordingTransport, no_sleep, nvd_page
from tests.unit.test_ai_service import ScriptedProvider
from tests.unit.test_cli_ai import GOOD, Provider
from tests.unit.test_cli_ai import run as scan_with_ai
from tests.unit.test_cli_reports import BASE, Scan

runner = CliRunner()
KEY = "fake-key-for-tests"
MARKER = "zq7Marker"
AI = ("--format", "json", "--ai", "local")
REAL_ASSESS = cli._assess


@pytest.fixture(autouse=True)
def asked(monkeypatch) -> Provider:
    """A scripted AI instead of the real one."""
    return Provider(monkeypatch, ScriptedProvider(GOOD))


@pytest.fixture
def scan(monkeypatch, tmp_path) -> Scan:
    monkeypatch.chdir(tmp_path)
    return Scan(monkeypatch)


def write(content: str) -> Path:
    cli.SETTINGS_PATH.write_text(content, encoding="utf-8")
    return cli.SETTINGS_PATH


def one_line(text: str) -> str:
    plain = re.sub(r"\x1b\[[0-9;]*m", "", text)  # in color in the CI
    return " ".join(re.sub(r"[│╭╮╰╯─]", " ", plain).split())


# --- Isolation ---


def test_the_settings_file_of_the_tests_is_never_the_real_one() -> None:
    assert Path.home() / ".patchwork" not in cli.SETTINGS_PATH.parents
    assert "patchwork-state" in str(cli.SETTINGS_PATH)
    assert not set(KNOWN_SETTINGS) & set(os.environ)


@pytest.mark.parametrize("arguments", [(*BASE, "--check-cve"), (*BASE, *AI), ("ai", "status")])
def test_a_settings_file_of_the_current_folder_is_ignored(scan, tmp_path, arguments) -> None:
    (tmp_path / "project").mkdir()
    for folder in (tmp_path, tmp_path / "project"):
        (folder / ".env").write_text(f"PATCHWORK_AI_PROVIDER={MARKER}\n{MARKER}", encoding="utf-8")
    os.chdir(tmp_path / "project")  # undone by the fixture

    result = runner.invoke(app, list(arguments))

    assert result.exit_code == 0 and MARKER not in result.output


# --- When the settings are read ---


def test_a_scan_that_needs_no_setting_does_not_read_them(scan, monkeypatch) -> None:
    write(MARKER)
    monkeypatch.setenv("PATCHWORK_AI_MODEL", "not a model")

    result = runner.invoke(app, [*BASE, "--format", "json"])

    assert result.exit_code == 0 and scan.collect_calls == 1


@pytest.mark.parametrize("arguments", [("--check-cve",), AI])
def test_a_refused_line_gives_code_2_before_any_request(scan, arguments) -> None:
    path = write(f"# note\n{MARKER}={MARKER}\n")

    result = runner.invoke(app, [*BASE, *arguments])

    assert (result.exit_code, scan.collect_calls) == (2, 0)
    assert result.stderr == (
        f"Settings file {path}, line 2: unknown setting. Known settings: "
        "PATCHWORK_AI_PROVIDER, PATCHWORK_AI_MODEL, PATCHWORK_AI_URL, NVD_API_KEY.\n"
    )


@pytest.mark.parametrize("arguments", [(*BASE, "--check-cve"), (*BASE, *AI), ("ai", "status")])
def test_a_file_that_cannot_be_read_gives_code_3(scan, arguments) -> None:
    cli.SETTINGS_PATH.mkdir()

    result = runner.invoke(app, list(arguments))

    assert (result.exit_code, scan.collect_calls) == (3, 0)
    assert re.fullmatch(r"Could not read the settings file: .+ \(.+\.env\)\.\n", result.stderr)
    assert str(cli.SETTINGS_PATH) in result.stderr


REFUSED = {
    "PATCHWORK_AI_PROVIDER": (
        AI,
        "has an unknown value. Known values: ollama, lmstudio, docker, llamacpp, vllm, other.",
    ),
    "PATCHWORK_AI_URL": (
        AI,
        "is not an address of this computer that Ollama can have. Example: http://127.0.0.1:11434.",
    ),
    "PATCHWORK_AI_MODEL": (AI, f"is not a valid model name. Example: {DEFAULT_MODEL}."),
    "NVD_API_KEY": (
        ("--check-cve",),
        "contains a character that a key cannot have. Copy it again.",
    ),
}


@pytest.mark.parametrize("source", ["environment", "settings file"])
@pytest.mark.parametrize("name", REFUSED)
def test_a_value_is_only_refused_by_the_commands_that_use_it(
    scan, monkeypatch, name, source
) -> None:
    arguments, reason = REFUSED[name]
    other = ("--check-cve",) if arguments == AI else AI
    if source == "environment":
        monkeypatch.setenv(name, f"{MARKER} {MARKER}")
    else:
        write(f"{name}={MARKER} {MARKER}")

    refused = runner.invoke(app, [*BASE, *arguments])
    status = runner.invoke(app, ["ai", "status"])
    calls = scan.collect_calls
    accepted = runner.invoke(app, [*BASE, *other])

    assert (refused.exit_code, status.exit_code, calls) == (2, 2, 0)
    assert refused.stderr == status.stderr == f"{name} ({source}) {reason}\n"
    assert status.stdout == ""
    assert accepted.exit_code == 0


# --- The model ---


def test_the_option_then_the_environment_then_the_file_then_the_default(
    scan, monkeypatch, asked
) -> None:
    scan_with_ai()
    write("PATCHWORK_AI_MODEL=file:1b")
    scan_with_ai("--force")
    monkeypatch.setenv("PATCHWORK_AI_MODEL", "environment:1b")
    scan_with_ai("--force")
    scan_with_ai("--force", "--ai-model", "option:1b")

    assert asked.models == [DEFAULT_MODEL, "file:1b", "environment:1b", "option:1b"]


# --- The key of the NVD ---


@pytest.fixture
def sources(monkeypatch) -> RecordingTransport:
    """The real clients of the public sources, on a fake transport."""

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.host == "services.nvd.nist.gov":
            return httpx.Response(200, json=nvd_page([]))
        return httpx.Response(200, json={"vulnerabilities": [], "data": []})

    transport = RecordingTransport(answer)
    for name in ("NVDClient", "KEVClient", "EPSSClient"):
        client = functools.partial(getattr(cli, name), transport=transport, sleeper=no_sleep)
        monkeypatch.setattr(cli, name, client)
    return transport


@pytest.fixture
def real_assessment(scan, monkeypatch, sources) -> RecordingTransport:
    monkeypatch.setattr(cli, "_assess", REAL_ASSESS)
    return sources


def everything_written(folder: Path) -> bytes:
    """The reports and the cache."""
    reports = sorted(folder.glob("patchwork-report.*"))
    assert len(reports) == 3 and cli.CACHE_PATH.exists()
    return b"".join(path.read_bytes() for path in (*reports, cli.CACHE_PATH))


@pytest.mark.parametrize("copied", [KEY, f"{KEY} ", f"{KEY}\u00a0"], ids=ascii)
@pytest.mark.parametrize("source", ["environment", "settings file"])
def test_the_key_only_goes_to_the_nvd(
    real_assessment, monkeypatch, tmp_path, copied, source
) -> None:
    if source == "environment":
        monkeypatch.setenv("NVD_API_KEY", copied)
    else:
        write(f"NVD_API_KEY={copied}")
    formats = [item for name in ("json", "markdown", "html") for item in ("--format", name)]

    result = runner.invoke(app, [*BASE, "--check-cve", *formats])

    sent = {request.url.host: request.headers.get("apiKey") for request in real_assessment.requests}
    assert result.exit_code == 0, result.output
    assert sent.pop("services.nvd.nist.gov") == KEY
    assert set(sent.values()) <= {None}
    assert not any(KEY in str(request.url) for request in real_assessment.requests)
    assert KEY not in result.output
    assert KEY.encode() not in everything_written(tmp_path)


def test_without_a_key_no_header_is_sent(real_assessment) -> None:
    result = runner.invoke(app, [*BASE, "--check-cve"])

    assert result.exit_code == 0 and real_assessment.requests
    assert not any("apiKey" in request.headers for request in real_assessment.requests)


@pytest.mark.parametrize("debug", ["0", "1"])
def test_the_key_is_not_in_the_trace_of_an_unexpected_error(
    real_assessment, monkeypatch, capsys, debug
) -> None:
    async def fail(*arguments) -> None:
        raise RuntimeError("bug")

    monkeypatch.setattr(CVEService, "assess", fail)
    monkeypatch.setenv("NVD_API_KEY", KEY)
    monkeypatch.setenv("PATCHWORK_DEBUG", debug)
    monkeypatch.setattr(sys, "argv", ["patchwork", *BASE, "--check-cve"])

    with pytest.raises(SystemExit) as stop:
        main()

    shown = capsys.readouterr()
    assert stop.value.code == 3 and "RuntimeError" in shown.err
    assert KEY not in shown.out + shown.err


# --- patchwork ai setup ---


def instructions(path: Path) -> str:
    editor = "notepad" if os.name == "nt" else "nano"
    return (
        "Open it, fill in what you need, then save it:\n"
        f'  {editor} "{path}"\n'
        "To check it: patchwork ai status\n"
    )


def test_setup_creates_the_file_once_and_says_what_to_do(monkeypatch, tmp_path) -> None:
    path = tmp_path / "home" / ".patchwork" / ".env"
    monkeypatch.setattr(cli, "SETTINGS_PATH", path)

    first = runner.invoke(app, ["ai", "setup"])
    created = path.read_text(encoding="utf-8")
    path.write_text(f"{created}# mine\n", encoding="utf-8")
    second = runner.invoke(app, ["ai", "setup"])

    assert (first.exit_code, second.exit_code) == (0, 0)
    assert created == TEMPLATE
    assert path.read_text(encoding="utf-8") == f"{TEMPLATE}# mine\n"
    assert first.stdout == f"Settings file created: {path}\n{instructions(path)}"
    assert second.stdout == (
        f"The settings file already exists, nothing was changed: {path}\n{instructions(path)}"
    )


def test_setup_in_a_protected_folder_is_a_clean_failure(monkeypatch, protected_folder) -> None:
    path = protected_folder / ".env"
    monkeypatch.setattr(cli, "SETTINGS_PATH", path)

    result = runner.invoke(app, ["ai", "setup"])

    assert result.exit_code == 3 and result.stdout == ""
    assert result.stderr.startswith(f"Could not write the settings file {path}: ")
    assert list(protected_folder.iterdir()) == []


def test_setup_with_a_file_in_place_of_the_folder_is_a_clean_failure(monkeypatch, tmp_path) -> None:
    (tmp_path / ".patchwork").touch()
    monkeypatch.setattr(cli, "SETTINGS_PATH", tmp_path / ".patchwork" / ".env")

    result = runner.invoke(app, ["ai", "setup"])

    assert result.exit_code == 3 and "Could not write the settings file" in result.stderr


# --- patchwork ai status ---


def test_status_starts_with_the_default_values() -> None:
    result = runner.invoke(app, ["ai", "status"])

    assert result.exit_code == 0
    assert result.stdout.splitlines()[:5] == [
        f"Settings file: {cli.SETTINGS_PATH} (not found)",
        "AI: ollama (default)",
        "Address: http://127.0.0.1:11434 (default)",
        f"Model: {DEFAULT_MODEL} (default)",
        "NVD key: not set",
    ]


def test_status_says_where_each_setting_comes_from(monkeypatch) -> None:
    write("PATCHWORK_AI_PROVIDER=lmstudio\nPATCHWORK_AI_MODEL=file:1b\n")
    monkeypatch.setenv("PATCHWORK_AI_URL", "http://localhost:4321")
    monkeypatch.setenv("NVD_API_KEY", KEY)

    result = runner.invoke(app, ["ai", "status"])

    assert result.stdout.splitlines()[:5] == [
        f"Settings file: {cli.SETTINGS_PATH} (found)",
        "AI: lmstudio (settings file)",
        "Address: http://127.0.0.1:4321/v1 (environment)",
        "Model: file:1b (settings file)",
        "NVD key: found (environment)",
    ]
    assert KEY not in result.output and str(len(KEY)) not in result.stdout.splitlines()[4]


def test_status_and_the_help_name_every_way_to_choose_the_model() -> None:
    status = one_line(runner.invoke(app, ["ai", "status"]).stdout)
    described = one_line(runner.invoke(app, ["scan", "--help"]).output)

    assert "--ai-model" in status and "PATCHWORK_AI_MODEL in the settings file" in status
    assert "PATCHWORK_AI_MODEL" in described and DEFAULT_MODEL in described
