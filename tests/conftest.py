"""Isole tous les tests du vrai dossier ~/.patchwork de l'utilisateur."""

import os
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from patchwork.settings import KNOWN_SETTINGS


@pytest.fixture(autouse=True)
def isolated_user_state(monkeypatch, tmp_path_factory) -> None:
    state = tmp_path_factory.mktemp("patchwork-state")
    monkeypatch.setattr("patchwork.cli.CACHE_PATH", state / "cache.sqlite3")
    monkeypatch.setattr("patchwork.cli.CHALLENGE_PATH", state / "challenges.json")
    monkeypatch.setattr("patchwork.cli.SETTINGS_PATH", state / ".env")
    for name in KNOWN_SETTINGS:  # a command that a test starts does not receive them either
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def protected_folder(tmp_path) -> Iterator[Path]:
    """A folder where the system refuses to create a file."""
    folder = tmp_path / "protected"
    folder.mkdir()
    if os.name == "nt":
        everyone = "*S-1-1-0"
        _icacls(folder, "/deny", f"{everyone}:(WD,AD)")  # new files, new folders
        yield folder
        _icacls(folder, "/remove:d", everyone)
    elif os.geteuid() == 0:
        pytest.skip("root can write everywhere")
    else:
        folder.chmod(0o500)
        yield folder
        folder.chmod(0o700)


def _icacls(folder: Path, *arguments: str) -> None:
    subprocess.run(["icacls", str(folder), *arguments], check=True, capture_output=True)
