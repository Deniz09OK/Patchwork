"""Exécution réelle du script du job « commit » dans des dépôts Git temporaires, et syntaxe bash.

Le workflow n'est pas lancé : le bloc ``run`` du job est extrait du YAML puis exécuté avec bash,
contre un dépôt « origin » nu, `tools/changelog.py` réel et un faux `uv` (le Python courant).
"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parent.parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "changelog.yml"
WINDOWS_GIT_BASH = Path(r"C:\Program Files\Git\bin\bash.exe")


def find_bash() -> str | None:
    if sys.platform == "win32":  # pas le bash.exe de WSL : seulement Git Bash
        return str(WINDOWS_GIT_BASH) if WINDOWS_GIT_BASH.exists() else None
    return shutil.which("bash")


BASH = find_bash()
needs_bash = pytest.mark.skipif(
    BASH is None and sys.platform == "win32",
    reason="Git Bash est introuvable sur ce poste Windows ; ces tests tournent sous Ubuntu en CI.",
)

CHANGELOG = "# Journal\n\n## [Unreleased]\n\n## [0.4.0] - 2026-12-14\n\n### Added\n\n- Ancienne.\n"


def run_blocks() -> list[tuple[str, str]]:
    """Tous les blocs ``run`` des workflows d'écriture (journal et release)."""
    blocks = []
    for path in (WORKFLOW, ROOT / ".github" / "workflows" / "release.yml"):
        data: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
        for job, content in data["jobs"].items():
            for step in content["steps"]:
                if "run" in step:
                    blocks.append((f"{path.name}:{job}/{step['name']}", step["run"]))
    return blocks


def commit_script() -> str:
    data: dict[str, Any] = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    return str(data["jobs"]["commit"]["steps"][-1]["run"])


# --- Test statique des blocs run ---


CHANGELOG_BLOCKS = [block for block in run_blocks() if block[0].startswith("changelog.yml:")]


@pytest.mark.parametrize(("name", "script"), CHANGELOG_BLOCKS)  # release.yml : tr '\n' voulu
def test_no_run_block_has_a_literal_backslash_n(name: str, script: str) -> None:
    assert "\\n" not in script, name


@pytest.mark.parametrize(("name", "script"), run_blocks())
def test_every_line_ending_with_a_backslash_is_followed_by_a_continuation(
    name: str, script: str
) -> None:
    lines = script.splitlines()
    for index, line in enumerate(lines):
        if line.rstrip().endswith("\\"):
            assert index + 1 < len(lines) and lines[index + 1].strip(), (name, index + 1)


@needs_bash
@pytest.mark.parametrize(("name", "script"), run_blocks())
def test_every_run_block_is_valid_bash(name: str, script: str, tmp_path: Path) -> None:
    assert BASH is not None
    path = tmp_path / "script.sh"
    path.write_bytes(script.encode("utf-8"))

    result = subprocess.run([BASH, "-n", str(path)], capture_output=True, text=True)

    assert result.returncode == 0, (name, result.stderr)


# --- Exécution du job « commit » ---


class Scenario:
    """Dépôt origin nu, clone de travail sur le commit de tête (détaché), faux uv et faux sleep."""

    def __init__(self, base: Path) -> None:
        self.base = base
        self.origin = base / "origin.git"
        self.runner = base / "runner"
        self.temp = base / "runner_temp"
        self.bin = base / "bin"
        empty = base / "gitconfig"
        empty.write_text("", encoding="utf-8")
        self.env = {
            **os.environ,
            "GIT_CONFIG_GLOBAL": str(empty),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Seed",
            "GIT_AUTHOR_EMAIL": "seed@example.org",
            "GIT_COMMITTER_NAME": "Seed",
            "GIT_COMMITTER_EMAIL": "seed@example.org",
        }
        self.temp.mkdir()
        self.bin.mkdir()
        python = Path(sys.executable).as_posix()
        (self.bin / "uv").write_bytes(
            f'#!/usr/bin/env bash\nshift 3\nexec "{python}" "$@"\n'.encode()
        )
        (self.bin / "sleep").write_bytes(b"#!/usr/bin/env bash\nexit 0\n")
        for name in ("uv", "sleep"):
            (self.bin / name).chmod(0o755)
        self.git(base, "init", "--bare", "-b", "develop", str(self.origin))
        self.seed = base / "seed"
        self.git(base, "clone", str(self.origin), str(self.seed))
        self.git(self.seed, "switch", "-c", "develop")
        (self.seed / "tools").mkdir()
        shutil.copy(ROOT / "tools" / "changelog.py", self.seed / "tools" / "changelog.py")
        (self.seed / "CHANGELOG.md").write_bytes(CHANGELOG.encode())
        self.commit(self.seed, "chore: base", ["CHANGELOG.md", "tools/changelog.py"])
        self.git(self.seed, "push", "origin", "develop")

    def git(self, cwd: Path, *args: str, env: dict[str, str] | None = None) -> str:
        result = subprocess.run(
            ["git", *args],
            cwd=cwd,
            env={**self.env, **(env or {})},
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        return result.stdout.strip()

    def commit(
        self, repo: Path, message: str, paths: list[str], author: tuple[str, str] | None = None
    ) -> str:
        env = {}
        if author:
            env = {"GIT_AUTHOR_NAME": author[0], "GIT_AUTHOR_EMAIL": author[1]}
        self.git(repo, "add", *paths)
        self.git(repo, "commit", "-q", "-m", message, env=env)
        return self.git(repo, "rev-parse", "HEAD")

    def head_feature(self, message: str = "feat(ai): ajoute un cas limite (#5)") -> str:
        (self.seed / "feature.py").write_text("x = 1\n", encoding="utf-8")
        sha = self.commit(
            self.seed, message, ["feature.py"], author=("Alice Martin", "alice@example.org")
        )
        self.git(self.seed, "push", "origin", "develop")
        self.git(self.base, "clone", str(self.origin), str(self.runner))
        self.git(self.runner, "checkout", "--detach", sha)
        return sha

    def advance_origin(self, path: str, content: str, message: str) -> str:
        (self.seed / path).parent.mkdir(parents=True, exist_ok=True)
        (self.seed / path).write_bytes(content.encode())
        sha = self.commit(self.seed, message, [path])
        self.git(self.seed, "push", "origin", "develop")
        return sha

    def run(self) -> subprocess.CompletedProcess[str]:
        assert BASH is not None
        script = self.base / "run.sh"
        script.write_bytes(commit_script().encode("utf-8"))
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
            "PATH": f"{self.bin.as_posix() if sys.platform != 'win32' else self.bin}"
            f"{os.pathsep}{self.env['PATH']}",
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

    def origin_head(self) -> str:
        return self.git(self.origin, "rev-parse", "develop")

    def show(self, rev: str, fmt: str) -> str:
        return self.git(self.origin, "show", "-s", f"--format={fmt}", rev)


@pytest.fixture
def scenario(tmp_path: Path) -> Scenario:
    return Scenario(tmp_path)


@needs_bash
def test_a_feature_commit_adds_exactly_one_entry_and_pushes_it(scenario: Scenario) -> None:
    head = scenario.head_feature()

    result = scenario.run()

    assert result.returncode == 0, result.stdout + result.stderr
    pushed = scenario.origin_head()
    assert pushed != head and scenario.git(scenario.origin, "rev-parse", f"{pushed}^") == head
    short = scenario.git(scenario.origin, "rev-parse", "--short=7", head)
    assert scenario.show(pushed, "%s") == f"docs(changelog): record {short}"
    assert scenario.show(pushed, "%an|%ae") == "Alice Martin|alice@example.org"
    assert scenario.show(pushed, "%b").strip() == ""  # aucun trailer
    assert "Co-authored-by" not in scenario.show(pushed, "%B")
    names = scenario.git(scenario.origin, "diff", "--name-only", f"{pushed}^", pushed)
    assert names == "CHANGELOG.md"
    added = scenario.git(scenario.origin, "diff", "-U0", f"{pushed}^", pushed, "--", "CHANGELOG.md")
    plus = [line for line in added.splitlines() if line.startswith("+") and line[1:].strip()]
    assert plus[1:] == ["+### Added", "+- Ajoute un cas limite (#5)"]


@needs_bash
def test_a_refused_push_is_retried_after_a_rebase_and_the_checks_run_again(
    scenario: Scenario,
) -> None:
    scenario.head_feature()
    other = scenario.advance_origin("docs/autre.md", "autre\n", "docs: autre fichier (#6)")

    result = scenario.run()

    assert result.returncode == 0, result.stdout + result.stderr
    assert "Push refused (attempt 1/3): develop moved, resuming with a rebase.\n" in result.stdout
    assert result.stdout.count("The changelog only contains the expected entry.") == 2
    pushed = scenario.origin_head()
    assert scenario.git(scenario.origin, "rev-parse", f"{pushed}^") == other
    assert scenario.show(pushed, "%s").startswith("docs(changelog): record ")


@needs_bash
def test_a_conflicting_rebase_pushes_nothing_and_fails(scenario: Scenario) -> None:
    scenario.head_feature()
    conflicting = CHANGELOG.replace(
        "## [Unreleased]\n\n", "## [Unreleased]\n\n### Added\n\n- Entrée concurrente (#6).\n\n"
    )
    other = scenario.advance_origin("CHANGELOG.md", conflicting, "docs: entrée à la main (#6)")

    result = scenario.run()

    assert result.returncode != 0
    # The whole message of the script: Git also prints the word "conflict" on its own.
    assert "::error::The rebase of the changelog commit failed (conflict): " in result.stdout
    assert scenario.origin_head() == other
    assert scenario.git(scenario.runner, "status", "--porcelain") == ""  # rebase abandonné


@needs_bash
def test_a_commit_without_entry_text_never_reaches_the_push(scenario: Scenario) -> None:
    scenario.head_feature(message="ci: pas d'entrée (#7)")

    result = scenario.run()

    assert (
        result.returncode != 0
    )  # apply refuse un message sans entrée : le job plan l'écarte avant
    assert scenario.origin_head() == scenario.git(scenario.runner, "rev-parse", "HEAD")


def test_the_scripts_are_extracted_from_the_real_workflow() -> None:
    assert "git push origin HEAD:refs/heads/develop" in commit_script()
    assert re.search(r"tools/changelog\.py apply", commit_script())
