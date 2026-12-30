"""The files that Patchwork writes on this computer: temporary files, folder and rights."""

import os
import stat
from pathlib import Path

import pytest

from patchwork import local_files
from patchwork.local_files import (
    create_private_file,
    create_private_folder,
    create_temporary,
    describe_os_error,
    keep_private,
)

posix_only = pytest.mark.skipif(os.name != "posix", reason="Windows has no such rights")


def rights(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def names(monkeypatch, *chosen: str) -> None:
    """The random names, in order."""
    remaining = iter(chosen)
    monkeypatch.setattr(local_files.secrets, "token_hex", lambda size: next(remaining))


# --- Temporary file ---


def test_a_temporary_file_is_new_empty_and_opened(tmp_path) -> None:
    first, one = create_temporary(tmp_path, ".prefix-")
    second, two = create_temporary(tmp_path, ".prefix-")
    os.write(first, b"a\nb\r\n")
    os.close(first)
    os.close(second)

    assert one != two and one.parent == tmp_path
    assert one.name.startswith(".prefix-") and one.suffix == ".tmp"
    assert one.read_bytes() == b"a\nb\r\n"  # as it was written, on Windows too
    assert two.read_bytes() == b""


@posix_only
def test_only_the_user_can_read_a_temporary_file(tmp_path) -> None:
    descriptor, path = create_temporary(tmp_path, ".prefix-")
    os.close(descriptor)

    assert rights(path) == 0o600


def test_a_name_that_is_taken_leads_to_another_one(tmp_path, monkeypatch) -> None:
    (tmp_path / ".prefix-taken.tmp").write_text("kept", encoding="utf-8")
    names(monkeypatch, "taken", "free")

    descriptor, path = create_temporary(tmp_path, ".prefix-")
    os.close(descriptor)

    assert path.name == ".prefix-free.tmp"
    assert (tmp_path / ".prefix-taken.tmp").read_text(encoding="utf-8") == "kept"


def test_the_attempts_have_an_end(tmp_path, monkeypatch) -> None:
    (tmp_path / ".prefix-taken.tmp").touch()
    names(monkeypatch, *["taken"] * 10)

    with pytest.raises(FileExistsError, match="No free name") as error:
        create_temporary(tmp_path, ".prefix-")

    assert error.value.filename == str(tmp_path)


@pytest.mark.parametrize("error", [PermissionError, FileNotFoundError, NotADirectoryError, OSError])
def test_any_other_error_stops_at_the_first_attempt(tmp_path, monkeypatch, error) -> None:
    attempts = []

    def refuse(path, flags, mode):
        attempts.append(path)
        raise error(13, "refused", str(path))

    monkeypatch.setattr(local_files.os, "open", refuse)

    with pytest.raises(error, match="refused"):
        create_temporary(tmp_path, ".prefix-")

    assert len(attempts) == 1


def test_a_protected_folder_refuses_at_once(protected_folder) -> None:
    with pytest.raises(PermissionError):
        create_temporary(protected_folder, ".prefix-")

    assert list(protected_folder.iterdir()) == []


# --- Private file ---


def test_a_private_file_is_created_once_with_its_folder(tmp_path) -> None:
    path = tmp_path / "home" / ".patchwork" / "file"

    assert create_private_file(path, "a\nb\n") is True
    assert create_private_file(path, "other") is False
    assert path.read_bytes() == f"a{os.linesep}b{os.linesep}".encode()


@posix_only
def test_only_the_user_can_read_a_private_file(tmp_path) -> None:
    path = tmp_path / ".patchwork" / "file"
    create_private_file(path, "text")

    assert (rights(path), rights(path.parent)) == (0o600, 0o700)


def test_a_private_file_that_could_not_be_written_is_removed(tmp_path) -> None:
    with pytest.raises(UnicodeEncodeError):
        create_private_file(tmp_path / "file", "\ud800")

    assert list(tmp_path.iterdir()) == []


def test_a_file_in_place_of_the_folder_is_an_error(tmp_path) -> None:
    (tmp_path / "file").touch()

    with pytest.raises(OSError):
        create_private_file(tmp_path / "file" / "inside", "text")


# --- Folder and rights ---


@posix_only
def test_the_folder_is_created_for_the_user_alone(tmp_path) -> None:
    folder = tmp_path / "home" / ".patchwork"

    create_private_folder(folder)
    create_private_folder(folder)  # it exists: no error

    assert rights(folder) == 0o700


@posix_only
def test_a_folder_that_exists_keeps_its_rights(tmp_path) -> None:
    folder = tmp_path / ".patchwork"
    folder.mkdir()
    folder.chmod(0o755)

    create_private_folder(folder)

    assert rights(folder) == 0o755


@posix_only
def test_a_file_becomes_private(tmp_path) -> None:
    path = tmp_path / "cache.sqlite3"
    path.touch()
    path.chmod(0o644)

    keep_private(path)

    assert rights(path) == 0o600


@pytest.mark.parametrize(("system", "expected"), [("posix", [0o600]), ("nt", [])])
def test_the_rights_only_change_on_linux_and_macos_and_a_refusal_is_ignored(
    monkeypatch, system, expected
) -> None:
    asked = []

    class NotOurs:
        def chmod(self, mode: int) -> None:
            asked.append(mode)
            raise PermissionError(1, "Operation not permitted")

    with monkeypatch.context() as patched:
        patched.setattr(local_files.os, "name", system)
        keep_private(NotOurs())

    assert asked == expected


# --- Reason of an error ---


@pytest.mark.parametrize(
    ("error", "described"),
    [
        (PermissionError(13, "Permission denied", "cache"), "Permission denied (cache)"),
        (OSError(28, "No space left on device"), "No space left on device"),
        (OSError("a reason without a number"), "a reason without a number"),
    ],
)
def test_a_reason_comes_without_the_number_of_the_error(error, described) -> None:
    assert describe_os_error(error) == described
