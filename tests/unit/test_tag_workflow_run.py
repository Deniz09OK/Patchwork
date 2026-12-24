"""Exécution réelle du script du job de création de tag, dans des dépôts Git temporaires.

Le bloc ``run`` est extrait de ``tag.yml`` puis exécuté avec bash contre un dépôt « origin » nu
(branches main et develop), le vrai ``tools/release.py`` et un faux ``uv`` (le Python courant).
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parent.parent.parent
TAG_WORKFLOW = ROOT / ".github" / "workflows" / "tag.yml"
WINDOWS_GIT_BASH = Path(r"C:\Program Files\Git\bin\bash.exe")


def find_bash() -> str | None:
    if sys.platform == "win32":
        return str(WINDOWS_GIT_BASH) if WINDOWS_GIT_BASH.exists() else None
    return shutil.which("bash")


BASH = find_bash()
pytestmark = pytest.mark.skipif(
    BASH is None and sys.platform == "win32",
    reason="Git Bash est introuvable sur ce poste Windows ; ces tests tournent sous Ubuntu en CI.",
)

PYPROJECT = '[project]\nname = "demo"\nversion = "{version}"\n'
CHANGELOG = "# Journal\n\n## [Unreleased]\n\n## [{version}] - 2026-12-14\n\n### Added\n\n- x\n"


def create_script() -> str:
    data: dict[str, Any] = yaml.safe_load(TAG_WORKFLOW.read_text(encoding="utf-8"))
    return str(data["jobs"]["create-tag"]["steps"][-1]["run"])


class Scenario:
    def __init__(self, base: Path) -> None:
        self.base = base
        self.origin = base / "origin.git"
        self.seed = base / "seed"
        self.runner = base / "runner"
        self.temp = base / "runner_temp"
        self.bin = base / "bin"
        config = base / "gitconfig"
        config.write_text("", encoding="utf-8")
        self.env = {
            **os.environ,
            "GIT_CONFIG_GLOBAL": str(config),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Deniz Ok",
            "GIT_AUTHOR_EMAIL": "deniz@example.org",
            "GIT_COMMITTER_NAME": "Deniz Ok",
            "GIT_COMMITTER_EMAIL": "deniz@example.org",
        }
        self.temp.mkdir()
        self.bin.mkdir()
        python = Path(sys.executable).as_posix()
        (self.bin / "uv").write_bytes(
            f'#!/usr/bin/env bash\nshift 3\nexec "{python}" "$@"\n'.encode()
        )
        (self.bin / "uv").chmod(0o755)
        self.git(base, "init", "--bare", "-b", "main", str(self.origin))
        self.git(base, "clone", str(self.origin), str(self.seed))
        self.git(self.seed, "switch", "-c", "develop")
        (self.seed / "tools").mkdir()
        shutil.copy(ROOT / "tools" / "release.py", self.seed / "tools" / "release.py")
        self.write("0.4.0", "0.4.0")
        self.commit("chore: base")
        self.git(self.seed, "branch", "main")  # main part de la même base
        self.git(self.seed, "push", "origin", "develop", "main")

    def git(self, cwd: Path, *args: str) -> str:
        done = subprocess.run(
            ["git", *args],
            cwd=cwd,
            env=self.env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        return done.stdout.strip()

    def write(self, version: str, section: str | None) -> None:
        (self.seed / "pyproject.toml").write_text(
            PYPROJECT.format(version=version), encoding="utf-8"
        )
        text = CHANGELOG.format(version=section) if section else "# Journal\n\n## [Unreleased]\n"
        (self.seed / "CHANGELOG.md").write_bytes(text.encode("utf-8"))

    def commit(self, message: str) -> str:
        self.git(self.seed, "add", "-A")
        self.git(self.seed, "commit", "-q", "-m", message)
        return self.git(self.seed, "rev-parse", "HEAD")

    def promote(self, version: str = "0.5.0", section: str | None = "0.5.0") -> str:
        self.git(self.seed, "switch", "-q", "develop")
        self.write(version, section)
        self.commit(f"chore(release): prepare version {version} (#9)")
        self.git(self.seed, "push", "-q", "origin", "develop")
        self.git(self.seed, "switch", "-q", "main")
        self.git(self.seed, "merge", "-q", "--no-ff", "-m", "Merge pull request #10", "develop")
        sha = self.git(self.seed, "rev-parse", "HEAD")
        self.git(self.seed, "push", "-q", "origin", "main")
        return sha

    def checkout_runner(self) -> None:
        """Le job clone main, historique complet, comme actions/checkout."""
        self.git(self.base, "clone", "-q", str(self.origin), str(self.runner))

    def run(
        self, sha: str, event: str = "push", version: str = ""
    ) -> subprocess.CompletedProcess[str]:
        assert BASH is not None
        script = self.base / "run.sh"
        script.write_bytes(create_script().encode("utf-8"))
        identity = {
            "GIT_AUTHOR_NAME",
            "GIT_AUTHOR_EMAIL",
            "GIT_COMMITTER_NAME",
            "GIT_COMMITTER_EMAIL",
        }
        env = {
            **{key: value for key, value in self.env.items() if key not in identity},
            "RUNNER_TEMP": self.temp.as_posix(),
            "PYTHONUTF8": "1",
            "EVENT": event,
            "VERSION": version,
            "PLANNED_SHA": sha,
            "PATH": f"{self.bin}{os.pathsep}{self.env['PATH']}",
        }
        return subprocess.run(
            [BASH, "--noprofile", "--norc", "-eo", "pipefail", script.as_posix()],
            cwd=self.runner,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def tags(self) -> list[str]:
        return self.git(self.origin, "tag", "--list").split()


@pytest.fixture
def scenario(tmp_path: Path) -> Scenario:
    return Scenario(tmp_path)


def test_a_promotion_creates_an_annotated_tag_on_the_pushed_commit(scenario: Scenario) -> None:
    sha = scenario.promote()
    scenario.checkout_runner()

    result = scenario.run(sha)

    assert result.returncode == 0, result.stdout + result.stderr
    assert scenario.tags() == ["v0.5.0"]
    assert scenario.git(scenario.origin, "cat-file", "-t", "v0.5.0") == "tag"
    assert scenario.git(scenario.origin, "rev-parse", "v0.5.0^{commit}") == sha
    shown = scenario.git(scenario.origin, "show", "-s", "--format=%B", "v0.5.0")
    assert "Version 0.5.0" in shown
    assert "github-actions[bot]" in scenario.git(scenario.origin, "cat-file", "-p", "v0.5.0")


def test_the_tag_goes_on_the_pushed_commit_even_if_main_moved_since(scenario: Scenario) -> None:
    sha = scenario.promote()
    scenario.write("0.5.0", "0.5.0")
    (scenario.seed / "later.txt").write_text("plus tard", encoding="utf-8")
    later = scenario.commit("docs: arrivé après la promotion")
    scenario.git(scenario.seed, "push", "-q", "origin", "main")
    scenario.checkout_runner()

    result = scenario.run(sha)

    assert result.returncode == 0, result.stdout + result.stderr
    assert scenario.git(scenario.origin, "rev-parse", "v0.5.0^{commit}") == sha != later


def test_an_ordinary_commit_on_main_never_creates_a_tag(scenario: Scenario) -> None:
    scenario.git(scenario.seed, "switch", "-q", "main")
    scenario.write("0.5.0", "0.5.0")
    sha = scenario.commit("chore: version changée à la main")
    scenario.git(scenario.seed, "push", "-q", "origin", "main")
    scenario.checkout_runner()

    result = scenario.run(sha)

    assert result.returncode != 0 and "2 parents expected, 1 found" in result.stderr
    assert scenario.tags() == []


def test_a_merge_that_does_not_come_from_develop_never_creates_a_tag(scenario: Scenario) -> None:
    scenario.git(scenario.seed, "switch", "-q", "-c", "side")
    scenario.write("0.5.0", "0.5.0")
    scenario.commit("feat: hors de develop")
    scenario.git(scenario.seed, "switch", "-q", "main")
    scenario.git(scenario.seed, "merge", "-q", "--no-ff", "-m", "Merge side", "side")
    sha = scenario.git(scenario.seed, "rev-parse", "HEAD")
    scenario.git(scenario.seed, "push", "-q", "origin", "main")
    scenario.checkout_runner()

    result = scenario.run(sha)

    assert result.returncode != 0
    assert "is not contained in origin/develop: it is not a promotion" in result.stderr
    assert scenario.tags() == []


def test_a_missing_changelog_section_never_creates_a_tag(scenario: Scenario) -> None:
    sha = scenario.promote("0.5.0", None)
    scenario.checkout_runner()

    result = scenario.run(sha)

    assert result.returncode != 0
    assert "CHANGELOG.md has no section for version 0.5.0." in result.stderr
    assert scenario.tags() == []


def test_a_tag_that_appeared_after_the_plan_is_never_replaced(scenario: Scenario) -> None:
    sha = scenario.promote()
    scenario.git(scenario.seed, "tag", "-a", "v0.5.0", "-m", "posé entre-temps", sha)
    scenario.git(scenario.seed, "push", "-q", "origin", "v0.5.0")
    before = scenario.git(scenario.origin, "rev-parse", "v0.5.0")
    scenario.checkout_runner()

    result = scenario.run(sha)

    assert result.returncode != 0
    assert "::error::The tag no longer has to be created (skip v0.5.0)." in result.stdout
    assert scenario.git(scenario.origin, "rev-parse", "v0.5.0") == before


def test_a_commit_that_left_main_never_creates_a_tag(scenario: Scenario) -> None:
    sha = scenario.promote()
    scenario.git(
        scenario.seed, "push", "-q", "-f", "origin", "main~1:main"
    )  # main revenue en arrière
    scenario.checkout_runner()

    result = scenario.run(sha)

    assert result.returncode != 0
    assert "The pushed commit is no longer contained in origin/main" in result.stderr
    assert scenario.tags() == []


def test_the_manual_dispatch_keeps_its_behaviour(scenario: Scenario) -> None:
    sha = scenario.promote()
    scenario.checkout_runner()

    wrong = scenario.run(sha, event="workflow_dispatch", version="0.9.9")
    assert wrong.returncode != 0 and scenario.tags() == []
    assert "pyproject.toml says 0.5.0, not 0.9.9" in wrong.stderr
    moved = scenario.run("0" * 40, event="workflow_dispatch", version="0.5.0")
    assert moved.returncode != 0 and "::error::main changed since the plan: " in moved.stdout
    assert scenario.tags() == []

    result = scenario.run(sha, event="workflow_dispatch", version="0.5.0")

    assert result.returncode == 0, result.stdout + result.stderr
    assert scenario.git(scenario.origin, "cat-file", "-t", "v0.5.0") == "tag"
    assert scenario.git(scenario.origin, "rev-parse", "v0.5.0^{commit}") == sha
