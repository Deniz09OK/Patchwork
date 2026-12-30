"""The commands of the documentation can be copied as they are, and their options exist.

Checked pages: the ``*.md`` files at the root, in ``demo/`` and ``knowledge/``, and under ``docs/``;
the changelog is left out, because it also describes the past. A command stays on one line, because
PowerShell and cmd do not continue it after ``\\``, and nothing follows it: cmd has no comment. The
examples never aim at a real site.
"""

import re
import shlex
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from typer.main import get_command

from patchwork.cli import app

ROOT = Path(__file__).parent.parent.parent
PAGES = sorted(
    path
    for folder in (ROOT, ROOT / "demo", ROOT / "knowledge", ROOT / "docs")
    for path in (folder.rglob("*.md") if folder.name == "docs" else folder.glob("*.md"))
    if path.name != "CHANGELOG.md"
)
NAMES = [path.relative_to(ROOT).as_posix() for path in PAGES]
# A program, after the variables that Bash accepts before it.
COMMAND = re.compile(
    r"(?:\w+=\S+ )*(?:patchwork|uv|pipx|winget|curl|docker|git|ollama|demo/scripts/\S+)(?: |$)"
)
# A name in ".example" never exists on the Internet (RFC 2606).
SAFE_HOSTS = {
    "127.0.0.1",
    "localhost",
    "lab.example",
    "your-site.example",
    "votre-site.example",
}


def block_commands(text: str) -> Iterator[tuple[int, str]]:
    """(line number, line) of every command of the fenced code blocks."""
    fenced = False
    for number, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("```"):
            fenced = not fenced
        elif fenced and COMMAND.match(line.strip()):
            yield number, line.strip()


def copy_problems(text: str) -> list[str]:
    """One message per command that does not work once copied, whatever the terminal."""
    problems = []
    for number, line in block_commands(text):
        if line.endswith(("\\", " `")):
            problems.append(f"line {number}: the command continues on the next line")
        if re.search(r"\s#(\s|$)", line):
            problems.append(f"line {number}: a comment follows the command")
        if "&&" in line:
            problems.append(f"line {number}: two commands on one line")
    return problems


def patchwork_commands(text: str) -> list[str]:
    """Every ``patchwork`` command, in the code blocks and in the code spans."""
    blocks = [line.removeprefix("uv run ") for _, line in block_commands(text)]
    spans = [
        " ".join(span.split()) for span in re.findall(r"`((?:uv run )?patchwork [^`]+)`", text)
    ]
    found = [*blocks, *(span.removeprefix("uv run ") for span in spans)]
    return [line for line in found if line.startswith("patchwork ")]


def real_targets(text: str) -> list[str]:
    """The addresses given to ``patchwork`` that could belong to someone."""
    found = []
    for line in patchwork_commands(text):
        for address in re.findall(r"https?://[^\s`]+", line):
            host = urlsplit(address).netloc.partition(":")[0]
            if host not in SAFE_HOSTS and not host.startswith("<"):
                found.append(address)
    return found


def unknown_options(line: str) -> list[str]:
    """The options of a ``patchwork`` command that the CLI does not have."""
    words = shlex.split(line)[1:]
    command = get_command(app)
    while words and words[0] in getattr(command, "commands", {}):
        command = command.commands[words.pop(0)]
    known = {name for parameter in command.params for name in parameter.opts} | {"--help"}
    return [word for word in words if word.startswith("--") and word.split("=")[0] not in known]


def test_the_pages_are_found() -> None:
    assert {"README.md", "README.fr.md", "demo/README.md", "docs/ai.md", "docs/fr/ai.md"} <= set(
        NAMES
    )
    for name in ("docs/usage.md", "docs/fr/usage.md"):
        assert len(patchwork_commands((ROOT / name).read_text(encoding="utf-8"))) >= 10, name


@pytest.mark.parametrize("name", NAMES)
def test_the_commands_can_be_copied_in_every_terminal(name: str) -> None:
    assert copy_problems((ROOT / name).read_text(encoding="utf-8")) == []


@pytest.mark.parametrize("name", NAMES)
def test_the_examples_never_aim_at_a_real_site(name: str) -> None:
    assert real_targets((ROOT / name).read_text(encoding="utf-8")) == []


@pytest.mark.parametrize("name", NAMES)
def test_the_options_of_the_examples_exist(name: str) -> None:
    lines = patchwork_commands((ROOT / name).read_text(encoding="utf-8"))

    assert [(line, unknown_options(line)) for line in lines if unknown_options(line)] == []


@pytest.mark.parametrize(
    ("name", "title"), [("README.md", "## Development"), ("README.fr.md", "## Développement")]
)
def test_the_readme_only_uses_uv_run_to_work_from_the_sources(name: str, title: str) -> None:
    # Someone who installed Patchwork has the command ``patchwork``, and no sources.
    for_users, found, for_contributors = (ROOT / name).read_text(encoding="utf-8").partition(title)

    assert found and "uv run" not in for_users
    assert "`uv run patchwork`" in for_contributors


# --- The checks themselves: each mistake is caught ------------------------------------------------


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("patchwork scan https://lab.example \\", "the command continues on the next line"),
        ("patchwork scan https://lab.example `", "the command continues on the next line"),
        ("uv run pytest   # the whole suite", "a comment follows the command"),
        ("uv run ruff check . && uv run mypy src/", "two commands on one line"),
        ("PATCHWORK_UPDATE_GOLDEN=1 uv run pytest \\", "the command continues on the next line"),
    ],
    ids=["backslash", "backtick", "comment", "two commands", "after a variable"],
)
def test_a_command_that_cannot_be_copied_is_reported(line: str, expected: str) -> None:
    assert copy_problems(f"Text\n\n```\n{line}\n```\n") == [f"line 4: {expected}"]


def test_a_directory_layout_is_not_a_command() -> None:
    assert copy_problems("```\ndemo/   # the local lab\n├── tools/   # scripts\n```\n") == []


@pytest.mark.parametrize("host", ["example.com", "www.example.org", "patchwork.invalid"])
def test_an_example_that_aims_at_another_site_is_reported(host: str) -> None:
    address = f"https://{host}/"

    assert real_targets(f"```\npatchwork scan {address}\n```\n") == [address]
    assert real_targets(f"Run `patchwork verify {address}` first.\n") == [address]


def test_an_option_that_does_not_exist_is_reported() -> None:
    assert unknown_options("patchwork scan https://lab.example --check-cves --force") == [
        "--check-cves"
    ]
    assert unknown_options("patchwork ai status --verbose") == ["--verbose"]
