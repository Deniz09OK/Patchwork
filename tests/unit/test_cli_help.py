"""Every command and command group has a description in the help, at every level."""

import re
from collections.abc import Iterator

import pytest
from typer.main import get_command
from typer.testing import CliRunner

from patchwork.cli import app

runner = CliRunner()


def commands(command, path: tuple[str, ...] = ()) -> Iterator[tuple[str, ...]]:
    """Path of each command and group of the application, found by walking it."""
    for name, child in getattr(command, "commands", {}).items():
        yield (*path, name)
        yield from commands(child, (*path, name))


COMMANDS = tuple(commands(get_command(app)))


def help_of(path: tuple[str, ...]) -> str:
    result = runner.invoke(app, [*path, "--help"], env={"COLUMNS": "200"})
    assert result.exit_code == 0, result.output
    return re.sub(r"\x1b\[[0-9;]*m", "", result.output)


def test_the_walk_reaches_the_commands_and_the_subcommands() -> None:
    assert {("verify",), ("scan",), ("ai",), ("ai", "status")} <= set(COMMANDS)


@pytest.mark.parametrize("path", COMMANDS, ids=" ".join)
def test_every_command_is_described_in_the_help_that_lists_it(path) -> None:
    row = rf"^\W*{re.escape(path[-1])}\s+\w"  # the name, then a word: not the border of the table

    assert re.search(row, help_of(path[:-1]), re.MULTILINE), f"no description: {' '.join(path)}"


def test_the_help_says_what_scan_does() -> None:
    description = (
        "Scan an authorized target for technologies, versions and, with --check-cve, known CVEs."
    )

    assert description in help_of(())
    assert description in help_of(("scan",))
