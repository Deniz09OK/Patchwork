"""Tag automatique à la promotion : décision skip / create / erreur, sur de vrais dépôts Git."""

import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).parent.parent.parent
spec = importlib.util.spec_from_file_location("release_tag_tool", ROOT / "tools" / "release.py")
assert spec is not None and spec.loader is not None
release: ModuleType = importlib.util.module_from_spec(spec)
sys.modules["release_tag_tool"] = release
spec.loader.exec_module(release)

PYPROJECT = '[project]\nname = "demo"\nversion = "{version}"\n'
CHANGELOG = "# Journal\n\n## [Unreleased]\n\n## [{version}] - 2026-12-14\n\n### Added\n\n- x\n"


def git(cwd: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "T",
        "GIT_AUTHOR_EMAIL": "t@example.org",
        "GIT_COMMITTER_NAME": "T",
        "GIT_COMMITTER_EMAIL": "t@example.org",
    }
    done = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return done.stdout.strip()


class Repo:
    """develop et main locaux ; les références « origin/... » sont les branches locales."""

    def __init__(self, path: Path) -> None:
        self.path = path
        git(path, "init", "-q", "-b", "develop")
        self.write("0.4.0", "0.4.0")
        self.commit("chore: base")
        git(path, "switch", "-q", "-c", "main")
        git(path, "switch", "-q", "develop")

    def write(self, version: str, section: str | None) -> None:
        (self.path / "pyproject.toml").write_text(
            PYPROJECT.format(version=version), encoding="utf-8"
        )
        (self.path / "CHANGELOG.md").write_text(
            CHANGELOG.format(version=section) if section else "# Journal\n\n## [Unreleased]\n",
            encoding="utf-8",
            newline="\n",  # as in the repository, on Windows too
        )

    def commit(self, message: str) -> str:
        git(self.path, "add", "-A")
        git(self.path, "commit", "-q", "-m", message)
        return git(self.path, "rev-parse", "HEAD")

    def promote(self, version: str = "0.5.0", section: str | None = "0.5.0") -> str:
        """develop reçoit la version, main la reçoit par un merge commit (promotion)."""
        self.write(version, section)
        self.commit(f"chore(release): prepare version {version} (#9)")
        git(self.path, "switch", "-q", "main")
        git(
            self.path,
            "merge",
            "-q",
            "--no-ff",
            "-m",
            "Merge pull request #10 from x/develop",
            "develop",
        )
        sha = git(self.path, "rev-parse", "HEAD")
        git(self.path, "switch", "-q", "develop")
        return sha

    def decide(self, sha: str, tags: list[str] | None = None) -> tuple[str, str]:
        refs = [f"{'0' * 40}\trefs/tags/{name}" for name in (tags or [])]
        return release.auto_tag(sha, refs, self.path, main="main", develop="develop")


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    return Repo(tmp_path)


def test_an_existing_tag_means_nothing_to_do(repo: Repo) -> None:
    sha = repo.promote()

    assert repo.decide(sha, ["v0.5.0"]) == ("skip", "v0.5.0")


def test_an_existing_tag_is_enough_even_for_an_ordinary_commit(repo: Repo) -> None:
    git(repo.path, "switch", "-q", "main")
    (repo.path / "notes.txt").write_text("ordinaire", encoding="utf-8")
    sha = repo.commit("docs: un push ordinaire sur main")

    assert repo.decide(sha, ["v0.4.0"]) == ("skip", "v0.4.0")


def test_a_valid_promotion_with_a_new_version_creates_the_tag(repo: Repo) -> None:
    sha = repo.promote()

    assert repo.decide(sha, ["v0.4.0"]) == ("create", "v0.5.0")


def test_the_version_is_read_from_the_pushed_commit_not_from_the_tip(repo: Repo) -> None:
    sha = repo.promote("0.5.0", "0.5.0")
    git(repo.path, "switch", "-q", "main")
    repo.write("0.6.0", "0.6.0")  # un commit plus récent sur main
    repo.commit("docs: plus récent")

    assert repo.decide(sha, ["v0.4.0"]) == ("create", "v0.5.0")


def test_the_tag_is_still_allowed_when_main_moved_after_the_pushed_commit(repo: Repo) -> None:
    sha = repo.promote()
    git(repo.path, "switch", "-q", "main")
    (repo.path / "x.txt").write_text("x", encoding="utf-8")
    repo.commit("docs: arrivé après")

    assert repo.decide(sha) == ("create", "v0.5.0")


def test_an_ordinary_commit_with_a_new_version_is_an_error(repo: Repo) -> None:
    git(repo.path, "switch", "-q", "main")
    repo.write("0.5.0", "0.5.0")
    sha = repo.commit("chore: change la version à la main")

    with pytest.raises(
        release.ReleaseError,
        match="^The pushed commit is not a promotion: 2 parents expected, 1 found",
    ):
        repo.decide(sha)


def test_a_merge_whose_second_parent_is_not_in_develop_is_an_error(repo: Repo) -> None:
    git(repo.path, "switch", "-q", "-c", "side")
    repo.write("0.5.0", "0.5.0")
    repo.commit("feat: hors de develop")
    git(repo.path, "switch", "-q", "main")
    git(repo.path, "merge", "-q", "--no-ff", "-m", "Merge branch side", "side")
    sha = git(repo.path, "rev-parse", "HEAD")

    with pytest.raises(
        release.ReleaseError,
        match="^The second parent of the pushed commit is not contained in develop",
    ):
        repo.decide(sha)


def test_a_missing_changelog_section_is_an_error(repo: Repo) -> None:
    sha = repo.promote("0.5.0", None)

    with pytest.raises(
        release.ReleaseError, match=r"^CHANGELOG\.md has no section for version 0\.5\.0"
    ):
        repo.decide(sha)


@pytest.mark.parametrize("version", ["0.5", "v0.5.0", "0.5.0-rc1", "00.5.0", "x"])
def test_an_invalid_version_is_an_error(repo: Repo, version: str) -> None:
    sha = repo.promote(version, "0.5.0")

    with pytest.raises(release.ReleaseError, match="^Invalid version: "):
        repo.decide(sha)


def test_a_commit_that_is_no_longer_in_main_is_an_error(repo: Repo) -> None:
    sha = repo.promote()
    git(repo.path, "branch", "-f", "main", "HEAD~1")  # main a été déplacée ailleurs

    with pytest.raises(
        release.ReleaseError, match="^The pushed commit is no longer contained in main"
    ):
        repo.decide(sha)


@pytest.mark.parametrize("sha", ["", "HEAD", "main", "abc", "G" * 40, "--all", "0" * 39])
def test_the_commit_must_be_a_full_hexadecimal_identifier(repo: Repo, sha: str) -> None:
    with pytest.raises(release.ReleaseError, match="^Invalid commit: the identifier must have 40 "):
        repo.decide(sha)
    with pytest.raises(release.ReleaseError, match="^Invalid commit: the identifier must have 40 "):
        release.commit_notes(sha, repo.path)


def test_an_unknown_commit_is_an_error(repo: Repo) -> None:
    with pytest.raises(release.ReleaseError):
        repo.decide("0" * 40)


def test_the_command_line_prints_the_decision_and_nothing_else(
    repo: Repo,
    tmp_path_factory: pytest.TempPathFactory,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sha = repo.promote()
    refs = tmp_path_factory.mktemp("refs") / "refs.txt"
    refs.write_text(f"{'0' * 40}\trefs/tags/v0.4.0\n", encoding="utf-8")
    monkeypatch.chdir(repo.path)

    code = release.main(
        ["auto-tag", "--sha", sha, "--refs", str(refs), "--main", "main", "--develop", "develop"]
    )

    assert code == 0 and capsys.readouterr().out == "create v0.5.0\n"
    refs.write_text(f"{'0' * 40}\trefs/tags/v0.5.0\n", encoding="utf-8")
    code = release.main(
        ["auto-tag", "--sha", sha, "--refs", str(refs), "--main", "main", "--develop", "develop"]
    )
    assert code == 0 and capsys.readouterr().out == "skip v0.5.0\n"


def test_the_release_notes_are_read_in_the_commit_not_in_the_files(
    repo: Repo, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    sha = repo.promote()
    (repo.path / "CHANGELOG.md").write_text("## [0.5.0]\n\n- later\n", encoding="utf-8")
    monkeypatch.chdir(repo.path)

    code = release.main(["release-notes", "--sha", sha])

    assert code == 0 and capsys.readouterr().out == "### Added\n\n- x\n"


def test_the_command_line_fails_with_a_clear_message_when_a_guard_refuses(
    repo: Repo,
    tmp_path_factory: pytest.TempPathFactory,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    git(repo.path, "switch", "-q", "main")
    repo.write("0.5.0", "0.5.0")
    sha = repo.commit("chore: à la main")
    refs = tmp_path_factory.mktemp("refs") / "refs.txt"
    refs.write_text("", encoding="utf-8")
    monkeypatch.chdir(repo.path)

    code = release.main(
        ["auto-tag", "--sha", sha, "--refs", str(refs), "--main", "main", "--develop", "develop"]
    )

    captured = capsys.readouterr()
    assert code == 1 and captured.out == ""
    assert captured.err.startswith("Error: The pushed commit is not a promotion: ")
