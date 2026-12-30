"""The files that Patchwork writes on this computer: its own folder and the temporary files."""

import contextlib
import errno
import os
import secrets
from pathlib import Path

_ATTEMPTS = 10
# Without O_BINARY, Windows changes the ends of the lines.
_FLAGS = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)


def create_temporary(directory: Path, prefix: str) -> tuple[int, Path]:
    """Creates an empty file for the user alone, under a random name, and opens it.

    Only a name that is already taken leads to another attempt. ``tempfile.mkstemp`` also tries
    again, almost without end, in a folder that refuses writing (Windows, Python 3.12).
    """
    for _ in range(_ATTEMPTS):
        path = directory / f"{prefix}{secrets.token_hex(8)}.tmp"
        try:
            return os.open(path, _FLAGS, 0o600), path
        except FileExistsError:
            continue
    raise FileExistsError(errno.EEXIST, "No free name for a temporary file", str(directory))


def create_private_folder(directory: Path) -> None:
    """Creates a folder for the user alone. One that exists already keeps its rights."""
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)


def create_private_file(path: Path, text: str) -> bool:
    """Creates a file for the user alone, and its folder. False if the file exists already.

    An existing file is never changed, and a file that could not be written entirely is removed.
    """
    create_private_folder(path.parent)
    try:
        descriptor = os.open(path, _FLAGS, 0o600)
    except FileExistsError:
        return False
    try:
        with open(descriptor, "w", encoding="utf-8") as file:
            file.write(text)
    except BaseException:
        with contextlib.suppress(OSError):
            path.unlink()
        raise
    return True


def keep_private(path: Path) -> None:
    """Hides a file from the other accounts (Linux and macOS), whoever created it before."""
    if os.name == "posix":
        with contextlib.suppress(OSError):  # not our file, or a file system without rights
            path.chmod(0o600)


def describe_os_error(error: OSError) -> str:
    """The reason given by the system and the path, without the number of the error."""
    reason = error.strerror or str(error)
    return f"{reason} ({error.filename})" if error.filename else reason
