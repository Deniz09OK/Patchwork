"""Entry point of ``patchwork``, also called ``patchwork-scan``, and of ``python -m patchwork``.

The CLI is imported in ``main``, so that an error during this import also gives code 3: code 1 means
that a threshold is reached.
"""

import io
import os
import shutil
import sys
import traceback
from collections.abc import Iterator
from typing import NoReturn

EXECUTION_ERROR = 3  # ExitCode.EXECUTION_ERROR of the CLI, which may be what cannot be imported
INTERRUPTED = 130  # what Typer gives after Ctrl+C, without a message
_INTERRUPTION = "\nInterrupted: Patchwork stopped before the end.\n"  # after the ^C of the terminal
DEBUG_VARIABLE = "PATCHWORK_DEBUG"
#: Set by the shell when it asks for the choices: one variable for each name of the command.
COMPLETION_VARIABLES = ("_PATCHWORK_COMPLETE", "_PATCHWORK_SCAN_COMPLETE")
#: Under this width, the tables of Rich cut the names of the options in the help of ``scan``.
NARROWEST_TABLE = 72


def main() -> None:
    """Runs the command. The codes that the CLI chooses itself go through unchanged."""
    try:
        _prepare_terminal()
        from patchwork.cli import app

        app()
    except KeyboardInterrupt:  # before Typer runs the command
        _stop(INTERRUPTED)
    except SystemExit as stop:
        if stop.code == INTERRUPTED:
            _stop(INTERRUPTED)
        raise
    except Exception as error:
        _stop(EXECUTION_ERROR, error)


def _prepare_terminal() -> None:
    """Settings of the output. Typer and Rich read the variables when they are imported."""
    if isinstance(sys.stdout, io.TextIOWrapper):
        # A character that the encoding does not have must not stop the command. For stderr,
        # Python already chooses "backslashreplace".
        sys.stdout.reconfigure(errors="replace")
    if any(os.environ.get(name) for name in COMPLETION_VARIABLES):
        os.environ["COLUMNS"] = "10000"  # PowerShell wants the help of an option on one line
    elif shutil.get_terminal_size().columns < NARROWEST_TABLE:
        os.environ.setdefault("TYPER_USE_RICH", "0")


def _stop(code: int, error: Exception | None = None) -> NoReturn:
    """Says why the command stops. The code is the same if nothing can be written."""
    try:
        sys.stderr.write(_INTERRUPTION if error is None else _escaped(_report(error)))
        sys.stderr.flush()
    except Exception:
        sys.stderr = None  # Python flushes it again on exit: a second failure gives code 120
    sys.exit(code)


def _report(error: Exception) -> str:
    if os.environ.get(DEBUG_VARIABLE) == "1":
        warning = "this trace can quote a response of the target. Read it before you share it."
        return f"{DEBUG_VARIABLE}=1: {warning}\n{''.join(traceback.format_exception(error))}"
    lines = [
        "Unexpected error: Patchwork stopped before the end.",
        "Its message is hidden, because it can quote a response of the target. Set "
        f"{DEBUG_VARIABLE}=1 to see it.",
        *_types_and_stacks(error),
    ]
    return "\n".join(lines) + "\n"


def _escaped(text: str) -> str:
    """Writes a control character as ``\\x1b``: a terminal could obey one sent by the target."""
    return "".join(
        item if item == "\n" or item.isprintable() else item.encode("unicode_escape").decode()
        for item in text
    )


def _types_and_stacks(error: BaseException) -> Iterator[str]:
    """The error and those linked to it. A message, a note or a line of source is never quoted."""
    pending, seen = [("", error)], set()
    while pending:
        link, current = pending.pop(0)
        if id(current) in seen:
            continue
        seen.add(id(current))
        yield f"{link}{type(current).__qualname__}"
        for frame, line in traceback.walk_tb(current.__traceback__):
            yield f'  File "{frame.f_code.co_filename}", line {line}, in {frame.f_code.co_name}'
        if isinstance(current, BaseExceptionGroup):
            pending += [("Contains: ", item) for item in current.exceptions]
        if current.__cause__ is not None:
            pending.append(("Caused by: ", current.__cause__))
        elif current.__context__ is not None and not current.__suppress_context__:
            pending.append(("Raised while handling: ", current.__context__))


if __name__ == "__main__":
    main()
