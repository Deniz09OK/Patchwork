import shutil
import subprocess
from pathlib import Path

import pytest

REPOSITORY = Path(__file__).parent.parent.parent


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
