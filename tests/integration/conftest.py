import shutil
import subprocess
from pathlib import Path

import pytest

REPOSITORY = Path(__file__).parent.parent.parent


@pytest.fixture
def private_home(monkeypatch, tmp_path) -> None:
    """An empty home folder for the commands that a test starts. uv keeps its own folders."""
    if shutil.which("uv") is None:
        pytest.skip("uv is needed to run the wheel")
    folders = {"UV_CACHE_DIR": ("cache", "dir"), "UV_PYTHON_INSTALL_DIR": ("python", "dir")}
    for variable, command in folders.items():
        done = subprocess.run(  # noqa: S603
            ["uv", "--color", "never", *command],  # noqa: S607
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        monkeypatch.setenv(variable, done.stdout.strip())
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))


@pytest.fixture(scope="session")
def wheel(tmp_path_factory) -> Path:
    """Wheel du projet, construite une seule fois pour toute la session."""
    if shutil.which("uv") is None:
        pytest.skip("uv est nécessaire pour construire la wheel")
    dist = tmp_path_factory.mktemp("dist")
    subprocess.run(  # noqa: S603
        ["uv", "build", "--wheel", "--out-dir", str(dist)],  # noqa: S607
        cwd=REPOSITORY,
        check=True,
        capture_output=True,
        timeout=300,
    )
    return next(dist.glob("*.whl"))
