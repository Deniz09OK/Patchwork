"""The terminal: its encoding, its width, the completion and Ctrl+C."""

import ast
import io
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from typer.main import get_command

import patchwork
import patchwork.cli as cli
from patchwork.__main__ import COMPLETION_VARIABLES, INTERRUPTED, main

ROOT = Path(patchwork.__file__).parent
INTERRUPTION = "\nInterrupted: Patchwork stopped before the end.\n"
OPTIONS = [
    name
    for parameter in get_command(cli.app).commands["scan"].params
    for name in (*parameter.opts, *parameter.secondary_opts)
    if name.startswith("--")
]
#: The command as the shell starts it: the completion depends on the name of the program.
COMMAND = "import sys; sys.argv[0] = {!r}; from patchwork.__main__ import main; main()"


def start(*arguments: str, name: str = "patchwork", **variables: str) -> str:
    """The output of the real command, without colors."""
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", **variables}
    if "TYPER_USE_RICH" not in variables:
        env.pop("TYPER_USE_RICH", None)
    done = subprocess.run(
        [sys.executable, "-c", COMMAND.format(name), *arguments],
        env=env,
        capture_output=True,
        timeout=60,
    )
    return re.sub(r"\x1b\[[0-9;]*m", "", done.stdout.decode("utf-8"))


@pytest.fixture
def variables(monkeypatch):
    """The entry point can set these two variables: they come back after the test."""
    for name in ("COLUMNS", "TYPER_USE_RICH", *COMPLETION_VARIABLES):
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
    return monkeypatch


# --- Encoding ---


def shown_texts(source: str) -> list[str]:
    """The texts of a module. Only the docstring of a command, which has a decorator, is shown."""
    tree = ast.parse(source)
    hidden = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef)
        and isinstance(node.body[0], ast.Expr)
        and not (isinstance(node, ast.FunctionDef) and node.decorator_list)
    }
    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in hidden
    ]


@pytest.mark.parametrize("module", ["__main__.py", "adapt.py", "cli.py", "settings.py"])
def test_the_texts_of_the_terminal_are_in_ascii(module: str) -> None:
    # Any other character is unreadable in a console of Windows that does not use UTF-8.
    texts = shown_texts((ROOT / module).read_text(encoding="utf-8"))

    assert texts and [text for text in texts if not text.isascii()] == []


@pytest.mark.parametrize("encoding", ["ascii", "cp437", "cp932", "cp949", "iso-8859-1", "utf-8"])
def test_a_character_that_the_encoding_does_not_have_is_replaced(variables, encoding) -> None:
    text = "a \u2014 b \u6f22 c \U0001f600 d"
    written = io.BytesIO()
    variables.setattr(sys, "stdout", io.TextIOWrapper(written, encoding=encoding))
    variables.setattr(cli, "app", lambda: print(text))

    main()
    sys.stdout.flush()

    shown = written.getvalue().decode(encoding).rstrip()
    assert shown == text.encode(encoding, "replace").decode(encoding)
    assert (shown == text) is (encoding == "utf-8")


@pytest.mark.parametrize("encoding", ["cp1252", "utf-8"])
@pytest.mark.parametrize(
    ("name", "errors"), [("stdout", "replace"), ("stderr", "backslashreplace")]
)
def test_a_character_is_also_replaced_in_a_pipe(variables, name, errors, encoding) -> None:
    text = "C:\\\u6f22\u5b57\\report.html"
    reader, writer = os.pipe()
    with open(reader, "rb") as received:
        # As Python opens them: "strict" for stdout, "backslashreplace" for stderr.
        opened = "strict" if name == "stdout" else errors
        with open(writer, "w", encoding=encoding, errors=opened) as pipe:
            variables.setattr(sys, name, pipe)
            variables.setattr(cli, "app", lambda: print(text, file=getattr(sys, name)))

            main()
            getattr(sys, name).flush()
        shown = received.read().decode(encoding).rstrip()

    assert shown == text.encode(encoding, errors).decode(encoding)
    assert (shown == text) is (encoding == "utf-8")


def test_an_output_that_is_not_a_text_file_changes_nothing(variables) -> None:
    variables.setattr(sys, "stdout", io.StringIO())
    variables.setattr(cli, "app", lambda: print("a \u2014 b"))

    main()

    assert sys.stdout.getvalue() == "a \u2014 b\n"


# --- Width ---


def test_the_help_never_cuts_the_name_of_an_option() -> None:
    widths = (20, 40, 60, 71, 72, 80)
    with ThreadPoolExecutor(3) as pool:
        texts = pool.map(lambda width: start("scan", "--help", COLUMNS=str(width)), widths)
        cut = {
            width: [name for name in OPTIONS if not re.search(rf"{name}(?![\w-])", text)]
            for width, text in zip(widths, texts, strict=True)
        }

    assert "--allow-stale-cache" in OPTIONS and cut == {width: [] for width in widths}


@pytest.mark.parametrize(
    ("columns", "chosen", "expected"),
    [
        ("40", None, "0"),
        ("71", None, "0"),
        ("72", None, None),
        ("200", None, None),
        ("40", "1", "1"),  # the choice of the user is kept
        ("200", "0", "0"),
    ],
)
def test_the_tables_are_only_turned_off_in_a_narrow_terminal(
    variables, columns, chosen, expected
) -> None:
    variables.setenv("COLUMNS", columns)
    if chosen is not None:
        variables.setenv("TYPER_USE_RICH", chosen)
    variables.setattr(cli, "app", lambda: None)

    main()

    assert os.environ.get("TYPER_USE_RICH") == expected
    assert os.environ["COLUMNS"] == columns


# --- Completion ---


@pytest.mark.parametrize(
    ("name", "variable", "columns"),
    [
        ("patchwork", "_PATCHWORK_COMPLETE", "40"),
        ("patchwork", "_PATCHWORK_COMPLETE", "80"),
        ("patchwork-scan", "_PATCHWORK_SCAN_COMPLETE", "40"),
    ],
)
def test_powershell_receives_the_help_of_each_option_on_one_line(name, variable, columns) -> None:
    lines = start(
        name=name,
        _TYPER_COMPLETE_ARGS=f"{name} scan --",
        _TYPER_COMPLETE_WORD_TO_COMPLETE="--",
        COLUMNS=columns,
        **{variable: "complete_powershell"},
    ).splitlines()

    assert {line.partition(":::")[0] for line in lines} >= set(OPTIONS)
    assert [line for line in lines if ":::" not in line] == []


@pytest.mark.parametrize("variable", COMPLETION_VARIABLES)
def test_the_help_keeps_its_width_after_a_completion(variables, variable: str) -> None:
    # PowerShell 7.5 and later keep the variable of the completion, empty, after the Tab key.
    variables.setenv(variable, "")
    variables.setenv("COLUMNS", "80")
    variables.setattr(cli, "app", lambda: None)

    main()

    assert os.environ["COLUMNS"] == "80"


# --- Ctrl+C ---


@pytest.mark.parametrize("error", [KeyboardInterrupt(), SystemExit(130)], ids=["early", "typer"])
def test_an_interruption_shows_one_line_and_gives_code_130(variables, capsys, error) -> None:
    def interrupt() -> None:
        raise error

    variables.setattr(cli, "app", interrupt)
    with pytest.raises(SystemExit) as stop:
        main()

    assert stop.value.code == INTERRUPTED == 130
    assert capsys.readouterr().err == INTERRUPTION


@pytest.mark.parametrize("code", [0, 1, 2, 3])
def test_another_end_shows_nothing_more(variables, capsys, code: int) -> None:
    def leave() -> None:
        raise SystemExit(code)

    variables.setattr(cli, "app", leave)
    with pytest.raises(SystemExit) as stop:
        main()

    assert stop.value.code == code
    assert capsys.readouterr().err == ""


def test_an_interruption_without_any_error_output_keeps_its_code(variables) -> None:
    def interrupt() -> None:
        raise SystemExit(130)

    variables.setattr(cli, "app", interrupt)
    variables.setattr(sys, "stderr", None)
    with pytest.raises(SystemExit) as stop:
        main()

    assert stop.value.code == 130
