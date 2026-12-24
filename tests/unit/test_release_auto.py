"""Niveau « auto » de la release : classement des commits depuis le tag de la version actuelle."""

import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).parent.parent.parent
spec = importlib.util.spec_from_file_location("release_auto_tool", ROOT / "tools" / "release.py")
assert spec is not None and spec.loader is not None
release: ModuleType = importlib.util.module_from_spec(spec)
sys.modules["release_auto_tool"] = release
spec.loader.exec_module(release)

SHA = "0123456789abcdef0123456789abcdef01234567"


def commit(message: str, parents: int = 1, sha: str = SHA) -> object:
    return release.CommitInfo(sha, parents, message)


def kind(message: str, parents: int = 1) -> str:
    return release.classify(message, parents)[0]


# --- Classement d'un commit ---


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("feat: ajoute une option (#1)", "minor"),
        ("feat(ai): ajoute une option (#1)", "minor"),
        ("fix: corrige (#1)", "patch"),
        ("fix(core): corrige (#1)", "patch"),
        ("perf: accélère (#1)", "patch"),
        ("perf(scan): accélère (#1)", "patch"),
        ("refactor: réorganise (#1)", "patch"),
        ("refactor(cli): réorganise (#1)", "patch"),
    ],
)
def test_each_type_gives_its_level(message: str, expected: str) -> None:
    assert kind(message) == expected


@pytest.mark.parametrize("name", ["docs", "test", "ci", "chore", "style", "build", "revert"])
def test_types_without_a_level_are_ignored(name: str) -> None:
    assert kind(f"{name}: quelque chose (#1)") == "ignored"
    assert kind(f"{name}(x): quelque chose (#1)") == "ignored"


@pytest.mark.parametrize(
    "message",
    [
        "feat!: change le format (#1)",
        "fix(api)!: change le code de sortie (#1)",
        "refactor(cli)!: renomme une option (#1)",
        "feat: change le format (#1)\n\nBREAKING CHANGE: le format change",
        "fix: corrige (#1)\n\nDétail.\n\nBREAKING-CHANGE: le code de sortie change",
        "chore!: abandonne une version de Python (#1)",
    ],
)
def test_a_breaking_change_is_detected_by_the_mark_or_by_the_footer(message: str) -> None:
    assert kind(message) == "breaking"


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        (
            "fix: corrige (#1)\n\nComme dans feat: x, et un BREAKING CHANGE: y en pleine phrase",
            "patch",
        ),
        ("docs: texte (#1)\n\nfeat: pas un titre\nfix: pas un titre non plus", "ignored"),
        ("fix: corrige (#1)\n\n  BREAKING CHANGE: indenté, donc pas un pied", "patch"),
        ("fix: corrige (#1)\n\nbreaking change: minuscules", "patch"),
        ("fix: corrige (#1) BREAKING CHANGE: dans le titre", "patch"),
    ],
)
def test_only_the_first_line_and_a_footer_at_line_start_count(message: str, expected: str) -> None:
    assert kind(message) == expected


@pytest.mark.parametrize(
    ("message", "parents"),
    [
        ("docs(changelog): record 1a2b3c4", 1),
        ("docs(changelog): record 1a2b3c4\n\nBREAKING CHANGE: ne compte pas", 1),
        ("chore(release): prepare version 0.5.0 (#60)", 1),
        ("feat: x (#1)", 2),
        ("Merge pull request #58 from Deniz09OK/develop\n\nfeat: dedans", 1),
        ("Merge branch 'main' into develop", 1),
    ],
)
def test_the_workflow_commits_releases_and_merges_are_ignored(message: str, parents: int) -> None:
    assert kind(message, parents) == "ignored"


@pytest.mark.parametrize(
    "message", ["titre libre", "Feat: majuscule", "feat:sans espace", "", "fix"]
)
def test_a_title_that_is_not_conventional_is_ignored_and_says_why(message: str) -> None:
    result, reason = release.classify(message, 1)

    assert result == "ignored" and reason == "title not conforming to Conventional Commits"


# --- Niveau final ---


def report(messages: list[str], current: str = "0.4.0") -> object:
    commits = [commit(text, sha=f"{index:040x}") for index, text in enumerate(messages)]
    return release.auto_report(commits, current)


def test_the_highest_level_wins() -> None:
    assert report(["fix: a", "feat: b", "perf: c", "docs: d"]).level == "minor"
    assert report(["fix: a", "refactor: b", "chore: c"]).level == "patch"
    assert report(["fix: a"]).version == "0.4.1"
    assert report(["feat: a"]).version == "0.5.0"


def test_a_breaking_change_is_a_minor_while_the_major_version_is_zero() -> None:
    result = report(["fix: a", "feat!: b"], "0.4.0")

    assert (result.level, result.version, result.refusal) == ("minor", "0.5.0", None)
    assert [row.kind for row in result.rows] == ["patch", "breaking"]


@pytest.mark.parametrize("current", ["1.0.0", "1.4.2", "2.0.0"])
def test_a_breaking_change_from_1x_is_refused_and_asks_for_major(current: str) -> None:
    result = report(["feat: a", "fix!: b"], current)

    assert result.level is None and result.version is None
    assert result.refusal.endswith('"auto" never chooses major, choose major explicitly.')


def test_from_1x_the_other_levels_still_work() -> None:
    assert report(["feat: a"], "1.2.3").version == "1.3.0"
    assert report(["fix: a"], "1.2.3").version == "1.2.4"


@pytest.mark.parametrize(
    "messages",
    [[], ["docs: a", "chore: b", "ci: c"], ["docs(changelog): record 1a2b3c4", "titre libre"]],
)
def test_without_a_publishable_commit_there_is_nothing_to_publish(messages: list[str]) -> None:
    result = report(messages)

    assert result.level is None and result.refusal.startswith("Nothing to publish: ")


# --- Lecture de Git ---


def git(cwd: Path, *args: str, env: dict[str, str] | None = None) -> str:
    base = {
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
        env={**base, **(env or {})},
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return done.stdout.strip()


def make_commit(repo: Path, message: str, name: str = "f.txt") -> str:
    (repo / name).write_text(message, encoding="utf-8")
    git(repo, "add", name)
    git(repo, "commit", "-q", "-m", message)
    return git(repo, "rev-parse", "HEAD")


PYPROJECT = '[project]\nname = "demo"\nversion = "{version}"\n'


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    git(tmp_path, "init", "-q", "-b", "develop")
    (tmp_path / "pyproject.toml").write_text(PYPROJECT.format(version="0.4.0"), encoding="utf-8")
    git(tmp_path, "add", "pyproject.toml")
    git(tmp_path, "commit", "-q", "-m", "chore: base")
    return tmp_path


def test_only_the_commits_after_the_tag_are_read(repo: Path) -> None:
    make_commit(repo, "feat: avant le tag (#1)")
    git(repo, "tag", "-a", "v0.4.0", "-m", "Version 0.4.0")
    make_commit(repo, "fix: après le tag (#2)")
    make_commit(repo, "docs: après le tag (#3)")

    commits = release.read_commits("v0.4.0", "HEAD", repo)

    assert [item.message.splitlines()[0] for item in commits] == [
        "docs: après le tag (#3)",
        "fix: après le tag (#2)",
    ]
    assert all(len(item.sha) == 40 and item.parents == 1 for item in commits)


def test_a_tag_on_a_merge_commit_excludes_what_it_already_contains(repo: Path) -> None:
    make_commit(repo, "feat: dans develop (#1)")
    git(repo, "switch", "-q", "-c", "main", "develop")
    git(repo, "merge", "-q", "--no-ff", "-m", "Merge pull request #2 from x/develop", "develop")
    git(repo, "tag", "-a", "v0.4.0", "-m", "Version 0.4.0")
    git(repo, "switch", "-q", "develop")
    make_commit(repo, "fix: après (#3)")

    commits = release.read_commits("v0.4.0", "develop", repo)

    assert [item.message.splitlines()[0] for item in commits] == ["fix: après (#3)"]


def test_a_merge_commit_is_read_with_its_two_parents(repo: Path) -> None:
    git(repo, "tag", "-a", "v0.4.0", "-m", "Version 0.4.0")
    git(repo, "switch", "-q", "-c", "side")
    make_commit(repo, "feat: sur la branche (#1)", "side.txt")
    git(repo, "switch", "-q", "develop")
    make_commit(repo, "fix: sur develop (#2)")
    git(repo, "merge", "-q", "--no-ff", "-m", "Merge branch side", "side")

    commits = release.read_commits("v0.4.0", "HEAD", repo)

    assert sorted(item.parents for item in commits) == [1, 1, 2]


def test_a_missing_tag_is_refused_and_asks_for_a_manual_level(repo: Path) -> None:
    with pytest.raises(
        release.ReleaseError, match=r"^Tag v0\.4\.0 does not exist: choose the level by hand"
    ):
        release.resolve_level("auto", "HEAD", PYPROJECT.format(version="0.4.0"), repo)


def test_a_manual_level_needs_neither_tag_nor_history(repo: Path) -> None:
    for level in ("patch", "minor", "major"):
        assert release.resolve_level(level, "HEAD", PYPROJECT.format(version="0.4.0"), repo) == (
            level,
            None,
        )
    with pytest.raises(release.ReleaseError, match=r"^Invalid level: .* \(expected: auto, "):
        release.resolve_level("énorme", "HEAD", PYPROJECT.format(version="0.4.0"), repo)


def test_auto_resolves_from_the_real_history(repo: Path) -> None:
    git(repo, "tag", "-a", "v0.4.0", "-m", "Version 0.4.0")
    make_commit(repo, "fix: a (#1)")
    make_commit(repo, "feat: b (#2)")

    level, summary = release.resolve_level("auto", "HEAD", PYPROJECT.format(version="0.4.0"), repo)

    assert level == "minor" and summary is not None
    assert "v0.4.0" in summary and "0.5.0" in summary


# --- Résumé : les titres sont des données non fiables ---

HOSTILE = [
    "fix: a | b\n| 0123456 | x | breaking change |",
    "feat: <script>alert(1)</script> [lien](http://exemple.test) ![img](u)",
    "::error::injection\n::set-output name=x::y",
    "fix: `code` **gras** _it_ ~~barré~~ # titre > citation",
    "fix: @utilisateur https://exemple.test/x &amp; &lt;b&gt;",
    "fix: a\r\n- puce\r\n## Titre",
    "fix: \x1b[31mrouge\x00\x07   ligne",
    "feat!: " + "long " * 80,
]


def test_hostile_titles_cannot_inject_a_row_a_command_or_markup() -> None:
    commits = [commit(text, sha=f"{index:040x}") for index, text in enumerate(HOSTILE)]
    result = release.auto_report(commits, "0.4.0")

    summary = release.render_summary(result, "v0.4.0")

    lines = summary.splitlines()
    assert not any(line.startswith("::") for line in lines)
    table = [line for line in lines if line.startswith("| ") and "---" not in line][1:]
    assert len(table) == len(HOSTILE)
    labels = "breaking change|minor|patch|ignored"
    for line in table:
        assert re.fullmatch(rf"\| [0-9a-f]{{7}} \| .+ \| ({labels}) \|", line), line
        assert len(re.findall(r"(?<!\\)\|", line)) == 4, line
    for raw in ("<script>", "](", "![", "https://", "&amp;", "\x1b", "\x00", " ", "\r"):
        assert raw not in summary, raw
    assert len(lines) == len(summary.splitlines())  # aucun retour à la ligne injecté
    assert max(len(line) for line in lines) < 1200  # les titres longs sont tronqués


def test_the_summary_shows_the_start_tag_the_level_the_version_and_a_row_per_commit() -> None:
    result = report(["fix: a (#1)", "feat: b (#2)", "docs: c (#3)", "feat!: d (#4)"])

    summary = release.render_summary(result, "v0.4.0")

    assert summary.splitlines()[:6] == [
        '## "auto" level',
        "",
        "- Starting tag: `v0.4.0`",
        "- Computed level: minor",
        "- New version: 0.5.0",
        "",
    ]
    assert "| Commit | Title | Classification |" in summary
    for label in ("patch", "minor", "ignored", "breaking change"):
        assert f"| {label} |" in summary


def test_a_commit_without_a_title_is_shown_as_empty() -> None:
    assert "| 0000000 | (empty) | ignored |" in release.render_summary(report([""]), "v0.4.0")


def test_a_refusal_is_in_the_summary_too() -> None:
    summary = release.render_summary(report(["docs: a (#1)"]), "v0.4.0")

    assert "- Computed level: refused\n- Refusal: Nothing to publish: " in summary
    assert "- New version: " not in summary and "| ignored |" in summary


# --- Ligne de commande et cohérence avec le job de création ---


def test_the_command_line_prints_only_the_level_and_writes_the_summary(
    repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    git(repo, "tag", "-a", "v0.4.0", "-m", "Version 0.4.0")
    make_commit(repo, "feat: b (#2)")
    monkeypatch.chdir(repo)
    summary = tmp_path / "level.md"

    code = release.main(
        ["resolve-level", "--bump", "auto", "--ref", "HEAD", "--summary", str(summary)]
    )

    assert code == 0 and capsys.readouterr().out == "minor\n"
    assert "0.5.0" in summary.read_text(encoding="utf-8")


def test_a_refusal_exits_with_an_error_but_still_writes_the_summary(
    repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    git(repo, "tag", "-a", "v0.4.0", "-m", "Version 0.4.0")
    make_commit(repo, "docs: seulement (#2)")
    monkeypatch.chdir(repo)
    summary = tmp_path / "level.md"

    code = release.main(
        ["resolve-level", "--bump", "auto", "--ref", "HEAD", "--summary", str(summary)]
    )

    captured = capsys.readouterr()
    assert code == 1 and captured.out == ""
    assert captured.err.startswith("Error: Nothing to publish: ")
    assert "- Computed level: refused" in summary.read_text(encoding="utf-8")


def test_the_creation_job_stops_when_the_level_or_the_version_changed_since_the_plan(
    repo: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    git(repo, "tag", "-a", "v0.4.0", "-m", "Version 0.4.0")
    make_commit(repo, "fix: a (#1)")
    monkeypatch.chdir(repo)
    args = ["resolve-level", "--bump", "auto", "--ref", "HEAD"]

    assert release.main([*args, "--expect-level", "patch", "--expect-version", "0.4.1"]) == 0
    make_commit(repo, "feat: arrivé entre le plan et la création (#2)")
    capsys.readouterr()
    code = release.main([*args, "--expect-level", "patch", "--expect-version", "0.4.1"])

    assert code == 1 and "changed since the plan (plan: patch 0.4.1, now: minor 0.5.0): " in (
        capsys.readouterr().err
    )


def test_expectations_also_apply_to_a_manual_level(
    repo: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(repo)
    args = ["resolve-level", "--bump", "minor", "--ref", "HEAD"]

    assert release.main([*args, "--expect-level", "minor", "--expect-version", "0.5.0"]) == 0
    capsys.readouterr()
    assert release.main([*args, "--expect-level", "minor", "--expect-version", "0.6.0"]) == 1
    assert release.main([*args, "--expect-level", "patch", "--expect-version", "0.5.0"]) == 1
