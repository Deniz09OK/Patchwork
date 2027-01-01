"""The entry point of the command: an unexpected error gives code 3 and shows no content."""

import ast
import errno
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

import patchwork
import patchwork.cli as cli
from patchwork.__main__ import EXECUTION_ERROR, _Pipe, _that_can_be_cut, main

ROOT = Path(patchwork.__file__).parent
PAGE = "<title>PAGE-EXCERPT</title>"
KEY = "FAKE-NVD-KEY"
CONTENT = ("PAGE-EXCERPT", KEY)

# Runs ``python -m patchwork`` after replacing one function of the CLI by ``fail``. It is a real
# file on purpose: a report that quotes the lines of the source would show the excerpt written here.
SCRIPT = f"""
import runpy
import sys

import typer

place, kind, entry, *arguments = sys.argv[1:]


def low():
    api_key = "{KEY}"
    raise ValueError("{PAGE}")


def fail(*args, **kwargs):
    api_key = "{KEY}"
    if kind == "exit 1":
        raise typer.Exit(code=1)
    if kind == "interrupt":
        raise KeyboardInterrupt
    if kind == "cause":
        try:
            low()
        except ValueError as error:
            raise RuntimeError("{PAGE}") from error
    if kind == "context":
        try:
            low()
        except ValueError:
            raise RuntimeError("{PAGE}")
    if kind == "group":
        errors = []
        try:
            low()
        except ValueError as error:
            error.add_note("{PAGE}")
            errors.append(error)
        raise ExceptionGroup("{PAGE}", [ExceptionGroup("{PAGE}", errors)])
    raise RuntimeError("{PAGE}")


class Refuse:
    def find_spec(self, name, path=None, target=None):
        if name == "patchwork.cli":
            fail()


if place == "import":
    sys.meta_path.insert(0, Refuse())
elif place:
    import patchwork.cli

    setattr(patchwork.cli, place, fail)
if kind == "broken stderr":
    sys.stderr.write = fail
sys.argv = ["patchwork", *arguments]
if entry == "app":
    patchwork.cli.app()
else:
    runpy.run_module("patchwork", run_name="__main__", alter_sys=True)
"""
SCAN = ("scan", "http://127.0.0.1:9", "--i-am-authorized", "--allow-private")
PLACES = {
    "scan": ("_collect", SCAN),
    "verify": ("ChallengeStore", ("verify", "http://127.0.0.1:9")),
    "ai status": ("status_lines", ("ai", "status")),
    "import": ("import", ("--version",)),
}


@pytest.fixture
def run(tmp_path):
    """Runs a Python command with an empty home folder; ``debug`` is the value of the variable."""
    script = tmp_path / "script.py"
    script.write_text(SCRIPT, encoding="utf-8")

    def start(*command: str, debug: str | None = None, **options) -> subprocess.CompletedProcess:
        home = {"HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}
        env = {**os.environ, **home, "PYTHONIOENCODING": "utf-8", "COLUMNS": "200"}
        env.pop("PATCHWORK_DEBUG", None)
        if debug is not None:
            env["PATCHWORK_DEBUG"] = debug
        streams = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, **options}
        command = [sys.executable, *(str(script) if item == "SCRIPT" else item for item in command)]
        return subprocess.run(command, env=env, timeout=60, check=False, **streams)

    return start


def simulate(run, name: str, kind: str = "plain", entry: str = "module", **options):
    place, arguments = PLACES[name]
    result = run("SCRIPT", place, kind, entry, *arguments, **options)
    return result.returncode, (result.stdout or b"").decode(), (result.stderr or b"").decode()


# --- Unexpected error: code 3, type and stack, no content ---


@pytest.mark.parametrize("name", PLACES)
def test_an_unexpected_error_gives_code_3_without_any_content(run, name) -> None:
    code, stdout, stderr = simulate(run, name)

    assert code == 3, stderr
    assert not any(item in stdout + stderr for item in CONTENT), stderr
    assert "Unexpected error" in stderr and "Unexpected error" not in stdout
    assert "RuntimeError" in stderr
    assert re.search(r'File ".*script\.py", line \d+, in fail', stderr)


@pytest.mark.parametrize("kind", ["cause", "context", "group"])
def test_linked_errors_show_their_type_and_stack_but_no_content(run, kind) -> None:
    code, stdout, stderr = simulate(run, "ai status", kind)

    assert code == 3, stderr
    assert not any(item in stdout + stderr for item in CONTENT), stderr
    assert "ValueError" in stderr
    assert re.search(r'File ".*script\.py", line \d+, in low', stderr)


@pytest.mark.parametrize("kind", ["plain", "cause", "context", "group"])
def test_the_debug_variable_shows_the_messages_but_no_local_variable(run, kind) -> None:
    code, stdout, stderr = simulate(run, "ai status", kind, debug="1")

    assert code == 3, stderr
    assert stderr.index("can quote a response of the target") < stderr.index("PAGE-EXCERPT")
    assert "Traceback (most recent call last)" in stderr
    assert KEY not in stdout + stderr and "PAGE-EXCERPT" not in stdout


def test_an_error_that_cannot_be_displayed_still_gives_code_3(run) -> None:
    assert simulate(run, "ai status", "broken stderr")[0] == 3
    reader, writer = os.pipe()
    os.close(reader)
    try:
        assert simulate(run, "ai status", stderr=writer)[0] == 3
    finally:
        os.close(writer)


# --- What must not change ---


@pytest.mark.parametrize(("kind", "expected"), [("exit 1", 1), ("interrupt", 130)])
def test_an_expected_stop_keeps_its_code(run, kind, expected) -> None:
    code, _, stderr = simulate(run, "ai status", kind)

    assert (code, "Unexpected error" in stderr) == (expected, False)


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        (("--version",), 0),
        (("--help",), 0),
        (("scan", "--help"), 0),
        (("scan", "http://127.0.0.1:9"), 2),
        (("scan", "http://127.0.0.1:9", "--i-am-authorized"), 2),
    ],
)
def test_the_output_and_the_code_are_those_of_the_application(run, arguments, expected) -> None:
    start = "import sys; sys.argv[0] = 'patchwork'; "
    entries = (
        "from patchwork.cli import app; app()",
        "from patchwork.__main__ import main; main()",
    )
    with ThreadPoolExecutor() as pool:
        before, after = pool.map(lambda entry: run("-c", start + entry, *arguments), entries)

    assert after.returncode == before.returncode == expected
    assert (after.stdout, after.stderr) == (before.stdout, before.stderr)


@pytest.mark.parametrize("options", [(), ("-u",)], ids=["buffered", "unbuffered"])
@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        (("--version",), 0),
        (("--help",), 0),
        (("scan", "--help"), 0),
        (("ai", "status"), 0),
        (("ai", "setup"), 0),
        (("verify", "http://127.0.0.1:9"), 0),
        (("scan", "http://127.0.0.1:9"), 2),
    ],
)
def test_an_output_that_is_cut_changes_nothing_else(run, arguments, expected, options) -> None:
    def cut(**streams: int) -> subprocess.CompletedProcess:
        reader, writer = os.pipe()
        os.close(reader)  # as ``patchwork ... | head`` once head has stopped
        try:
            pipes = {name: writer for name in streams}
            return run(*options, "-m", "patchwork", *arguments, **pipes)
        finally:
            os.close(writer)

    whole = run(*options, "-m", "patchwork", *arguments)
    without_stdout = cut(stdout=1)
    without_both = cut(stdout=1, stderr=1)

    assert whole.returncode == without_stdout.returncode == without_both.returncode == expected
    assert without_stdout.stderr == whole.stderr


def test_only_a_pipe_without_a_reader_is_ignored(tmp_path) -> None:
    with (tmp_path / "file").open("w", encoding="utf-8") as file:
        assert _that_can_be_cut(file) is file
    assert _that_can_be_cut(None) is None

    class Full:
        """A disk without room, behind the output."""

        raw = property(lambda self: self)

        def write(self, data: bytes) -> int:
            raise OSError(errno.ENOSPC, "No space left")

    pipe = _Pipe.__new__(_Pipe)
    pipe._raw = Full()
    with pytest.raises(OSError, match="No space left"):
        pipe.write(b"text")


def test_python_m_patchwork_keeps_its_name_in_the_help(run) -> None:
    text = run("-m", "patchwork", "--help").stdout.decode()

    assert "python -m patchwork" in re.sub(r"\x1b\[[0-9;]*m", "", text)  # in color in the CI


# --- In the same process ---


def test_the_code_is_the_one_of_the_cli() -> None:
    assert EXECUTION_ERROR == cli.ExitCode.EXECUTION_ERROR == 3


def stop_with(monkeypatch, error: Exception) -> None:
    """Runs ``main`` with an application that raises ``error``."""

    def fail() -> None:
        raise error

    monkeypatch.setattr(cli, "app", fail)
    with pytest.raises(SystemExit) as stop:
        main()
    assert stop.value.code == 3


@pytest.mark.parametrize("value", [None, "", "0", "true", "2", "11", " 1"])
def test_only_the_value_1_of_the_debug_variable_shows_the_message(
    monkeypatch, capsys, value
) -> None:
    if value is None:
        monkeypatch.delenv("PATCHWORK_DEBUG", raising=False)
    else:
        monkeypatch.setenv("PATCHWORK_DEBUG", value)
    stop_with(monkeypatch, RuntimeError(PAGE))
    assert "PAGE-EXCERPT" not in capsys.readouterr().err

    monkeypatch.setenv("PATCHWORK_DEBUG", "1")
    stop_with(monkeypatch, RuntimeError(PAGE))
    assert "PAGE-EXCERPT" in capsys.readouterr().err


CONTROLS = ("\x1b", "\x07", "\r", "\t", "\x7f", "\x9b", "\u202e", "\u2028")


@pytest.mark.parametrize("place", ["message", "note", "cause"])
@pytest.mark.parametrize("control", CONTROLS, ids=ascii)
def test_the_debug_mode_escapes_the_control_characters(monkeypatch, capsys, control, place) -> None:
    text = f"é€漢 [{control}] 2J"
    error = RuntimeError(text if place == "message" else "")
    if place == "note":
        error.add_note(text)
    if place == "cause":
        error.__cause__ = ValueError(text)
    monkeypatch.setenv("PATCHWORK_DEBUG", "1")
    stop_with(monkeypatch, error)

    stderr = capsys.readouterr().err
    assert f"é€漢 [{ascii(control)[1:-1]}] 2J" in stderr
    assert all(item == "\n" or item.isprintable() for item in stderr)


def test_the_default_mode_escapes_the_control_characters(monkeypatch, capsys) -> None:
    # Only a name can carry one here: the name of a class, of a function or of a file.
    monkeypatch.delenv("PATCHWORK_DEBUG", raising=False)
    stop_with(monkeypatch, type("Erreur_é" + "".join(CONTROLS), (Exception,), {})(PAGE))

    stderr = capsys.readouterr().err
    assert r"Erreur_é\x1b\x07\r\t\x7f\x9b\u202e\u2028" in stderr
    assert all(item == "\n" or item.isprintable() for item in stderr)


def test_errors_linked_in_a_loop_are_shown_once(monkeypatch, capsys) -> None:
    first, second = ValueError(PAGE), RuntimeError(PAGE)
    first.__cause__, second.__context__ = second, first
    monkeypatch.delenv("PATCHWORK_DEBUG", raising=False)
    stop_with(monkeypatch, first)

    stderr = capsys.readouterr().err
    assert (stderr.count("ValueError"), stderr.count("RuntimeError")) == (1, 1)


def test_without_any_error_output_the_code_is_still_3(monkeypatch) -> None:
    monkeypatch.setattr(sys, "stderr", None)
    stop_with(monkeypatch, RuntimeError(PAGE))


# --- Typer: no local variable, even when the application is called directly ---


def test_typer_shows_no_local_variable(run) -> None:
    _, stdout, stderr = simulate(run, "ai status", entry="app")

    assert "RuntimeError" in stderr and KEY not in stdout + stderr


def test_every_typer_application_hides_the_local_variables() -> None:
    # Typer 0.20 shows them by default, later releases do not: the setting must be written.
    applications = [
        {item.arg: item.value for item in node.keywords}
        for path in sorted(ROOT.rglob("*.py"))
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Call) and ast.unparse(node.func).split(".")[-1] == "Typer"
    ]

    assert len(applications) == 2
    for keywords in applications:
        assert ast.literal_eval(keywords["pretty_exceptions_show_locals"]) is False
