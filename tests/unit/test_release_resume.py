"""Reprise d'une release interrompue : dépôts Git temporaires, aucun réseau, aucune PR réelle."""

# ruff: noqa: E501  (tables de cas et messages attendus)

import json
import os
import subprocess
from datetime import date
from pathlib import Path

import pytest

from tests.unit.test_release import CHANGELOG, PYPROJECT, release

LOCK = (
    '[[package]]\nname = "httpx"\nversion = "0.28.1"\n\n'
    '[[package]]\nname = "demo"\nversion = "0.1.0"\nsource = { editable = "." }\n'
)  # « demo » : le nom de la distribution dans le pyproject.toml de ces tests
VERSION = "0.2.0"
BRANCH = f"release/v{VERSION}"


def git(repo: Path, *arguments: str, when: str | None = None) -> str:
    environment = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    if when:
        environment["GIT_COMMITTER_DATE"] = environment["GIT_AUTHOR_DATE"] = f"{when}T12:00:00+0000"
    done = subprocess.run(  # noqa: S603
        ["git", *arguments],  # noqa: S607
        cwd=repo,
        env=environment,
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.strip()


def write(repo: Path, name: str, content: str) -> None:
    (repo / name).write_bytes(content.encode("utf-8"))


def commit(repo: Path, message: str, when: str = "2026-12-05") -> str:
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message, when=when)
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    path = tmp_path / "depot"
    path.mkdir()
    git(path, "init", "-q", "-b", "develop")
    for key, value in (("user.name", "test"), ("user.email", "test@example.invalid"),
                       ("core.autocrlf", "false"), ("commit.gpgsign", "false")):  # fmt: skip
        git(path, "config", key, value)
    write(path, "pyproject.toml", PYPROJECT)
    write(path, "CHANGELOG.md", CHANGELOG)
    write(path, "uv.lock", LOCK)
    write(path, "README.md", "lisez-moi\n")
    commit(path, "base")
    git(path, "update-ref", "refs/remotes/origin/develop", "HEAD")
    return path


def make_release(
    repo: Path,
    *,
    version: str = VERSION,
    day: str = "2026-12-06",
    changelog_day: str | None = None,
    from_ref: str = "origin/develop",
    extra: dict[str, str] | None = None,
    pyproject_version: str | None = None,
    commits: int = 1,
) -> str:
    """Construit la branche distante telle que le workflow la créerait (ou une variante piégée)."""
    git(repo, "switch", "-q", "--detach", from_ref)
    parent_py = (repo / "pyproject.toml").read_text(encoding="utf-8")
    parent_log = (repo / "CHANGELOG.md").read_text(encoding="utf-8")
    parent_lock = (repo / "uv.lock").read_text(encoding="utf-8")
    write(
        repo, "pyproject.toml", release.set_project_version(parent_py, pyproject_version or version)
    )
    write(
        repo,
        "CHANGELOG.md",
        release.update_changelog(parent_log, version, date.fromisoformat(changelog_day or day)),
    )
    write(
        repo,
        "uv.lock",
        release.set_lock_version(parent_lock, version, release.read_project_name(parent_py)),
    )
    for name, content in (extra or {}).items():
        write(repo, name, content)
    sha = commit(repo, f"chore(release): prepare version {version}", when=day)
    for index in range(commits - 1):
        write(repo, "README.md", f"suite {index}\n")
        sha = commit(repo, "commit en trop", when=day)
    git(repo, "update-ref", f"refs/remotes/origin/release/v{version}", sha)
    git(repo, "switch", "-q", "develop")
    git(repo, "reset", "-q", "--hard", "origin/develop")
    return sha


def refs(repo: Path) -> str:
    return git(repo, "for-each-ref", "--format=%(refname) %(objectname)")


def assess(repo: Path, version: str = VERSION) -> None:
    release.assess_branch(version, branch=f"origin/release/v{version}", cwd=repo)


# --- Branche conforme ou non -----------------------------------------------------------------------


def test_a_branch_identical_to_what_the_workflow_creates_is_accepted(repo: Path) -> None:
    make_release(repo)

    assess(repo)


def test_a_conforming_branch_stays_accepted_after_develop_moved_on(repo: Path) -> None:
    make_release(repo)
    write(repo, "README.md", "nouveau commit sur develop\n")
    sha = commit(repo, "autre PR", when="2026-12-07")
    git(repo, "update-ref", "refs/remotes/origin/develop", sha)

    assess(repo)  # le parent de la branche est toujours un ancêtre de develop


@pytest.mark.parametrize(
    ("label", "options", "message"),
    [
        (
            "content of pyproject differs",
            {"pyproject_version": "0.3.0"},
            "content of pyproject.toml on",
        ),
        (
            "changelog date differs from the commit date",
            {"changelog_day": "2026-12-01"},
            "content of CHANGELOG.md on",
        ),
        (
            "another file is modified",
            {"extra": {"README.md": "piégé\n"}},
            "instead of ['CHANGELOG.md', ",
        ),
        (
            "a malicious file is added",
            {"extra": {"evil.sh": "rm -rf /\n"}},
            "instead of ['CHANGELOG.md', ",
        ),
        (
            "the lock file is edited",
            {"extra": {"uv.lock": LOCK.replace("httpx", "evil")}},
            "content of uv.lock on",
        ),
        ("two commits", {"commits": 2}, "has 2 commit(s) more than origin/develop"),
    ],
)
def test_a_diverging_branch_is_refused_and_left_untouched(repo, label, options, message) -> None:
    make_release(repo, **options)
    before = refs(repo)

    with pytest.raises(release.ReleaseError, match="resumption refused") as error:
        assess(repo)

    assert message in str(error.value), label
    assert refs(repo) == before  # aucune référence modifiée ni supprimée


def test_a_branch_that_does_not_start_from_develop_is_refused(repo: Path) -> None:
    git(repo, "switch", "-q", "-c", "ailleurs")
    write(repo, "README.md", "commit absent de develop\n")
    stray = commit(repo, "hors develop")
    git(repo, "switch", "-q", "develop")
    git(repo, "update-ref", "refs/remotes/origin/ailleurs", stray)
    make_release(repo, from_ref="origin/ailleurs")

    with pytest.raises(release.ReleaseError, match=r"has 2 commit\(s\) more than "):
        assess(repo)


def test_a_merge_commit_branch_is_refused(repo: Path) -> None:
    make_release(repo)
    git(repo, "switch", "-q", "--detach", "origin/release/v0.2.0")
    git(repo, "switch", "-q", "-c", "fusion")
    write(repo, "README.md", "fusion\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "x", when="2026-12-06")
    git(repo, "merge", "-q", "--no-ff", "-m", "fusion", "origin/develop", when="2026-12-06")
    git(repo, "update-ref", "refs/remotes/origin/release/v0.2.0", "HEAD")
    git(repo, "switch", "-q", "develop")

    with pytest.raises(release.ReleaseError, match="resumption refused"):
        assess(repo)


def test_a_version_not_above_the_parent_is_refused(repo: Path) -> None:
    make_release(repo)

    with pytest.raises(release.ReleaseError, match=r"^Version 0\.1\.0 is not greater than "):
        release.assess_branch("0.1.0", branch=f"origin/{BRANCH}", cwd=repo)


def test_a_missing_branch_or_unknown_reference_is_a_clear_error(repo: Path) -> None:
    with pytest.raises(release.ReleaseError, match=r"^Git command failed \(rev-list\): "):
        assess(repo)


# --- Décision -------------------------------------------------------------------------------------------


def never() -> None:
    raise AssertionError("la branche n'existe pas : rien à comparer")


def refuse() -> None:
    raise release.ReleaseError("branche divergente")


BRANCH_LINE = f"abc123\trefs/heads/{BRANCH}"
OPEN = {"number": 5, "state": "OPEN", "url": "https://github.com/x/y/pull/5", "headRefName": BRANCH}


def decide(refs_lines, prs, verify=lambda: None, changelog=CHANGELOG, version=VERSION) -> str:
    return release.decide(version, refs_lines, prs, changelog, verify)


def test_without_a_branch_the_branch_and_the_pr_are_created() -> None:
    assert decide(["1\trefs/heads/develop"], [], never) == "create-branch-and-pr"


def test_a_conforming_branch_without_a_pr_only_gets_its_pr() -> None:
    assert decide([BRANCH_LINE], []) == "open-pr"


def test_an_existing_open_pr_means_nothing_to_do() -> None:
    assert decide([BRANCH_LINE], [OPEN]) == "nothing-to-do"


@pytest.mark.parametrize("state", ["CLOSED", "MERGED", "closed"])
def test_a_closed_or_merged_pr_is_never_reopened_automatically(state: str) -> None:
    with pytest.raises(release.ReleaseError, match="^A closed or merged PR already exists for "):
        decide([BRANCH_LINE], [{**OPEN, "state": state}])


def test_a_pr_without_its_branch_is_left_to_a_human() -> None:
    with pytest.raises(
        release.ReleaseError, match="^A PR exists for .* but the branch is missing: "
    ):
        decide(["1\trefs/heads/develop"], [OPEN], never)


def test_a_diverging_branch_stops_the_decision() -> None:
    with pytest.raises(release.ReleaseError, match="divergente"):
        decide([BRANCH_LINE], [], refuse)
    with pytest.raises(release.ReleaseError, match="divergente"):
        decide([BRANCH_LINE], [OPEN], refuse)  # même avec une PR : elle ne couvre pas le doute


def test_a_published_version_is_never_resumed() -> None:
    with pytest.raises(
        release.ReleaseError, match=r"^Tag v0\.2\.0 already exists: version already published"
    ):
        decide([BRANCH_LINE, "2\trefs/tags/v0.2.0"], [])
    with pytest.raises(release.ReleaseError, match=r"^Version 0\.2\.0 is already in CHANGELOG\.md"):
        decide([], [], never, changelog=CHANGELOG.replace("[0.1.0]", "[0.2.0]"))


def test_pull_requests_of_other_branches_are_ignored() -> None:
    other = {**OPEN, "headRefName": "release/v0.9.0"}

    assert decide([BRANCH_LINE], [other]) == "open-pr"


def test_an_invalid_version_is_refused() -> None:
    with pytest.raises(release.ReleaseError, match="^Invalid version: "):
        decide([], [], version="0.2")


# --- Décision de bout en bout sur un dépôt Git temporaire ----------------------------------------------


def run_decide(repo: Path, tmp_path: Path, branch: bool, prs: list[dict], monkeypatch) -> str:
    monkeypatch.chdir(repo)
    refs_file, prs_file = tmp_path / "refs.txt", tmp_path / "prs.json"
    refs_file.write_text("1\trefs/heads/develop\n" + (BRANCH_LINE + "\n" if branch else ""))
    prs_file.write_text(json.dumps(prs))
    return release.run(
        ["decide", "--version", VERSION, "--refs", str(refs_file), "--prs", str(prs_file),
         "--changelog", str(repo / "CHANGELOG.md")]
    )  # fmt: skip


def test_the_cli_decision_on_a_real_repository(repo: Path, tmp_path: Path, monkeypatch) -> None:
    assert run_decide(repo, tmp_path, False, [], monkeypatch) == "create-branch-and-pr"
    make_release(repo)
    before = refs(repo)

    assert run_decide(repo, tmp_path, True, [], monkeypatch) == "open-pr"
    assert run_decide(repo, tmp_path, True, [OPEN], monkeypatch) == "nothing-to-do"
    assert refs(repo) == before


def test_the_cli_refuses_a_diverging_branch_without_touching_it(
    repo: Path, tmp_path: Path, monkeypatch
) -> None:
    make_release(repo, extra={"evil.sh": "x\n"})
    before = refs(repo)

    with pytest.raises(release.ReleaseError, match="resumption refused"):
        run_decide(repo, tmp_path, True, [], monkeypatch)

    assert refs(repo) == before


def test_the_cli_refuses_an_invalid_pr_list(repo: Path, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(repo)
    (tmp_path / "refs.txt").write_text("")
    (tmp_path / "prs.json").write_text("{pas du json")
    arguments = ["decide", "--version", VERSION, "--refs", str(tmp_path / "refs.txt"),
                 "--prs", str(tmp_path / "prs.json"), "--changelog", str(repo / "CHANGELOG.md")]  # fmt: skip

    with pytest.raises(release.ReleaseError, match="^The list of PRs is not valid JSON"):
        release.run(arguments)
    (tmp_path / "prs.json").write_text('{"a": 1}')
    with pytest.raises(release.ReleaseError, match="^The list of PRs is not valid JSON"):
        release.run(arguments)


def test_the_cli_assess_command(repo: Path, monkeypatch) -> None:
    make_release(repo)
    monkeypatch.chdir(repo)

    result = release.run(["assess", "--version", VERSION, "--branch", f"origin/{BRANCH}"])

    assert result == f"Branch origin/{BRANCH} conforms to release {VERSION}."


# --- Capacité de création de PR ---------------------------------------------------------------------------


def test_a_refused_setting_is_a_certain_denial_with_the_exact_setting_name() -> None:
    verdict, message = release.pr_capability('{"can_approve_pull_request_reviews": false}')

    assert verdict == "denied"
    assert "Allow GitHub Actions to create and approve pull requests" in message
    assert "No branch was pushed." in message


def test_an_allowed_setting_is_not_presented_as_a_guarantee() -> None:
    verdict, message = release.pr_capability(
        '{"default_workflow_permissions": "read", "can_approve_pull_request_reviews": true}'
    )

    assert verdict == "allowed"
    assert "This is not a guarantee: an organization or branch rule may still refuse" in message


@pytest.mark.parametrize(
    "payload",
    [
        "",
        "pas du json",
        "[]",
        "null",
        '"false"',
        "{}",
        '{"message": "Resource not accessible by integration", "status": "403"}',
        '{"can_approve_pull_request_reviews": null}',
        '{"can_approve_pull_request_reviews": "false"}',
        '{"can_approve_pull_request_reviews": 0}',
    ],
)
def test_an_unreadable_setting_is_unknown_and_never_a_green_light(payload: str) -> None:
    verdict, message = release.pr_capability(payload)

    assert verdict == "unknown"
    assert "the ability to create a PR is unknown" in message
    assert "running the workflow again resumes the branch already pushed" in message


def test_the_capability_command_fails_only_on_a_certain_denial() -> None:
    allowed = release.run(
        ["check-pr-capability"], stdin=['{"can_approve_pull_request_reviews": true}']
    )
    unknown = release.run(["check-pr-capability"], stdin=[])

    assert allowed.startswith("allowed: ") and unknown.startswith("unknown: ")
    with pytest.raises(
        release.ReleaseError, match="^GitHub Actions is not allowed to create PRs: "
    ):
        release.run(["check-pr-capability"], stdin=['{"can_approve_pull_request_reviews": false}'])


# --- uv.lock ------------------------------------------------------------------------------------------------


def test_only_the_project_version_changes_in_the_lock_file() -> None:
    updated = release.set_lock_version(LOCK, "0.2.0", "demo")

    changed = [
        (a, b) for a, b in zip(LOCK.splitlines(), updated.splitlines(), strict=True) if a != b
    ]
    assert changed == [('version = "0.1.0"', 'version = "0.2.0"')]
    assert release.lock_version(updated, "demo") == "0.2.0" and 'version = "0.28.1"' in updated


def test_the_lock_file_without_the_project_or_with_a_bad_version_is_refused() -> None:
    with pytest.raises(release.ReleaseError, match="^Package demo is missing from the lock file"):
        release.set_lock_version('[[package]]\nname = "httpx"\nversion = "1"\n', "0.2.0", "demo")
    with pytest.raises(release.ReleaseError, match="^Package patchwork is missing"):
        release.set_lock_version(LOCK, "0.2.0", "patchwork")  # un autre nom n'est jamais deviné
    with pytest.raises(release.ReleaseError, match="^Invalid version: "):
        release.set_lock_version(LOCK, "v0.2", "demo")
