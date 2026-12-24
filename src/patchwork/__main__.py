"""Entry point of the ``patchwork`` command and of ``python -m patchwork``.

The CLI is imported in ``main``, so that an error during this import also gives code 3: code 1 means
that a threshold is reached.
"""

import os
import sys
import traceback
from collections.abc import Iterator

EXECUTION_ERROR = 3  # ExitCode.EXECUTION_ERROR of the CLI, which may be what cannot be imported
DEBUG_VARIABLE = "PATCHWORK_DEBUG"


def main() -> None:
    """Runs the command. The codes that the CLI chooses itself go through unchanged."""
    try:
        from patchwork.cli import app

        app()
    except Exception as error:
        try:
            sys.stderr.write(_escaped(_report(error)))
            sys.stderr.flush()
        except Exception:
            sys.stderr = None  # Python flushes it again on exit: a second failure gives code 120
        sys.exit(EXECUTION_ERROR)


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
