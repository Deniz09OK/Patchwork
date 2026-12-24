"""Calcul de version et garde-fous du script de release, sans réseau ni dépôt Git."""

import importlib.util
import io
import sys
from datetime import date
from pathlib import Path

import pytest
from markdown_it import MarkdownIt

ROOT = Path(__file__).parent.parent.parent
spec = importlib.util.spec_from_file_location("release_tool", ROOT / "tools" / "release.py")
assert spec is not None and spec.loader is not None
release = importlib.util.module_from_spec(spec)
sys.modules["release_tool"] = release
spec.loader.exec_module(release)

PYPROJECT = """\
[build-system]
requires = ["hatchling"]

[project]
name = "demo"
version = "0.1.0"  # écrit par le workflow
dependencies = ["httpx>=0.28"]

[tool.other]
version = "9.9.9"
"""
CHANGELOG = """\
# Journal

## [Unreleased]

### Added

- Une nouvelle fonctionnalité.

## [0.1.0] - 2026-12-05

Point de départ.
"""
TODAY = date(2026, 12, 6)


# --- Calcul de la version suivante ---


@pytest.mark.parametrize(
    ("current", "level", "expected"),
    [
        ("0.1.0", "patch", "0.1.1"),
        ("0.1.0", "minor", "0.2.0"),
        ("0.1.0", "major", "1.0.0"),
        ("1.9.9", "patch", "1.9.10"),
        ("1.9.9", "minor", "1.10.0"),
        ("1.9.9", "major", "2.0.0"),
        ("1.2.3", "minor", "1.3.0"),  # le correctif repasse à 0
        ("1.2.3", "major", "2.0.0"),  # mineur et correctif repassent à 0
        ("0.0.0", "patch", "0.0.1"),
        ("10.20.30", "patch", "10.20.31"),
    ],
)
def test_bump_from_a_reference_version(current: str, level: str, expected: str) -> None:
    assert release.bump(current, level) == expected


@pytest.mark.parametrize(
    "version",
    [
        "", "1", "1.0", "1.0.0.0", "v1.0.0", "1.0.0-rc.1", "1.0.0+build", "01.0.0", "1.00.0",
        "1.0.00", "-1.0.0", "1.-1.0", "1.a.0", "1.0.x", " 1.0.0", "1.0.0 ", "1.0.0\n", "1,0,0",
        "１.0.0", "1..0", ".1.0", "1.0.", None, 1, 1.0, ["1", "0", "0"], True,
    ],
)  # fmt: skip
def test_invalid_versions_are_refused(version) -> None:
    with pytest.raises(release.ReleaseError, match="^Invalid version: "):
        release.parse_version(version)
    with pytest.raises(release.ReleaseError):
        release.bump(version, "patch")


@pytest.mark.parametrize(
    "level",
    ["", "Major", "MINOR", "prerelease", "premajor", " patch", "patch ", None, 1, ["patch"]],
)
def test_invalid_levels_are_refused(level) -> None:
    with pytest.raises(release.ReleaseError, match="^Invalid level: "):
        release.bump("1.0.0", level)


def test_the_three_levels_are_exactly_major_minor_patch() -> None:
    assert release.LEVELS == ("major", "minor", "patch")


# --- pyproject.toml et journal ---


def test_the_project_version_is_read_from_the_project_table_only() -> None:
    assert release.read_project_version(PYPROJECT) == "0.1.0"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "[project]\nname = 'x'\n",
        "[tool.x]\nversion = '1.0.0'\n",
        "[project\n",
        "[project]\nversion = 1\n",
    ],
)
def test_a_missing_or_malformed_project_version_is_refused(text: str) -> None:
    with pytest.raises(release.ReleaseError):
        release.read_project_version(text)


def test_only_the_project_version_line_changes() -> None:
    updated = release.set_project_version(PYPROJECT, "0.2.0")

    assert release.read_project_version(updated) == "0.2.0"
    assert (
        'version = "0.2.0"  # écrit par le workflow' not in updated
    )  # commentaire retiré proprement
    before, after = PYPROJECT.splitlines(), updated.splitlines()
    changed = [(old, new) for old, new in zip(before, after, strict=True) if old != new]
    assert len(before) == len(after) and len(changed) == 1
    assert changed[0][0].startswith("version = ") and changed[0][1] == 'version = "0.2.0"'
    assert 'version = "9.9.9"' in updated  # une autre table n'est jamais modifiée


def test_line_endings_are_preserved() -> None:
    crlf = PYPROJECT.replace("\n", "\r\n")

    updated = release.set_project_version(crlf, "1.0.0")

    assert updated.count("\r\n") == crlf.count("\r\n") and "\n" not in updated.replace("\r\n", "")


def test_setting_an_invalid_version_or_on_a_file_without_the_line_is_refused() -> None:
    with pytest.raises(release.ReleaseError):
        release.set_project_version(PYPROJECT, "1.0")
    with pytest.raises(release.ReleaseError, match='^"version" line not found'):
        release.set_project_version("[project]\nname = 'x'\n", "1.0.0")


def test_the_changelog_publishes_the_unreleased_section() -> None:
    updated = release.update_changelog(CHANGELOG, "0.2.0", TODAY)

    assert (
        "## [Unreleased]\n\n## [0.2.0] - 2026-12-06\n\n### Added\n\n- Une nouvelle fonctionnalité."
        in updated
    )
    assert updated.count("## [Unreleased]") == 1
    assert updated.index("## [0.2.0]") < updated.index("## [0.1.0]")
    assert updated.endswith("Point de départ.\n")
    assert release.changelog_versions(updated) == {"0.2.0", "0.1.0"}


def test_the_changelog_refuses_empty_missing_or_duplicate_sections() -> None:
    empty = CHANGELOG.replace("- Une nouvelle fonctionnalité.", "")
    with pytest.raises(release.ReleaseError, match='^No entry in "Unreleased": nothing to publish'):
        release.update_changelog(empty, "0.2.0", TODAY)
    with pytest.raises(release.ReleaseError, match=r"^Section .* not found in CHANGELOG\.md\.$"):
        release.update_changelog("# Journal\n", "0.2.0", TODAY)
    with pytest.raises(release.ReleaseError, match=r"already contains version 0\.1\.0"):
        release.update_changelog(CHANGELOG, "0.1.0", TODAY)
    with pytest.raises(release.ReleaseError, match="^Invalid version: "):
        release.update_changelog(CHANGELOG, "v0.2.0", TODAY)


def test_the_former_french_heading_is_no_longer_recognized() -> None:
    former = CHANGELOG.replace("## [Unreleased]", "## [Non publié]")

    with pytest.raises(release.ReleaseError, match=r'^Section "## \[Unreleased\]" not found'):
        release.update_changelog(former, "0.2.0", TODAY)


def test_an_unreleased_section_at_the_end_of_the_file_is_handled() -> None:
    text = "# Journal\n\n## [Unreleased]\n\n- Seule entrée.\n"

    assert "## [0.2.0] - 2026-12-06" in release.update_changelog(text, "0.2.0", TODAY)


# --- Notes of a GitHub release ---

PUBLISHED = """\
# Changelog

## [Unreleased]

- not published yet

## [0.3.0] - 2026-12-06

### Added

- a first entry that continues
  on a second line, then
  `on a third one` (#2)
- a short entry (#3)

### Fixed

- the last entry (#4)

## [0.2.0] - 2026-12-05

First version.
"""


def test_the_release_notes_are_the_section_of_the_version_with_whole_entries() -> None:
    assert release.release_notes(PUBLISHED, "0.3.0") == (
        "### Added\n\n"
        "- a first entry that continues on a second line, then `on a third one` (#2)\n"
        "- a short entry (#3)\n\n"
        "### Fixed\n\n"
        "- the last entry (#4)"
    )
    assert release.release_notes(PUBLISHED, "0.2.0") == "First version."


@pytest.mark.parametrize(
    ("section", "expected"),
    [
        ("- a\n  b\n  - c\n    d\n  1. e\n- f", "- a b\n  - c\n    d\n  1. e\n- f"),
        ("- a\n\n  second\n  paragraph", "- a\n\n  second paragraph"),
        ("- a\n  b\n\n  ```\n  c\n  d\n  ```", "- a\n  b\n\n  ```\n  c\n  d\n  ```"),
    ],
    ids=["nested list", "two paragraphs", "code block"],
)
def test_the_release_notes_only_join_the_lines_of_a_paragraph(section: str, expected: str) -> None:
    changelog = f"# Changelog\n\n## [0.3.0] - 2026-12-06\n\n{section}\n"

    assert release.release_notes(changelog, "0.3.0") == expected


def test_the_release_notes_refuse_a_missing_an_empty_and_an_invalid_version() -> None:
    with pytest.raises(release.ReleaseError, match=r"^CHANGELOG\.md has no section for .* 0\.4\.0"):
        release.release_notes(PUBLISHED, "0.4.0")
    with pytest.raises(release.ReleaseError, match=r"^The section of version 0\.2\.0 is empty"):
        release.release_notes(PUBLISHED.replace("First version.", ""), "0.2.0")
    with pytest.raises(release.ReleaseError, match="^Invalid version: "):
        release.release_notes(PUBLISHED, "Unreleased")


def test_no_line_break_is_left_inside_the_notes_of_the_real_versions() -> None:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    versions = release.changelog_versions(changelog)

    assert {"0.6.0", "0.6.1"} <= versions
    for version in versions:
        notes = release.release_notes(changelog, version)
        section = changelog.split(f"## [{version}]")[1].split("\n## [")[0].split("\n", 1)[1]
        inline = [token for block in MarkdownIt().parse(notes) for token in block.children or []]
        assert notes.split() == section.split(), version  # the same words, in the same order
        assert not [token for token in inline if token.type in {"softbreak", "hardbreak"}], version


# --- Doublons ---


REFS = [
    "1111111111111111111111111111111111111111\trefs/heads/develop",
    "2222222222222222222222222222222222222222\trefs/heads/release/v0.3.0",
    "3333333333333333333333333333333333333333\trefs/tags/v0.1.0",
    "4444444444444444444444444444444444444444\trefs/tags/v0.1.0^{}",
]


def test_an_existing_branch_tag_or_changelog_section_is_refused() -> None:
    with pytest.raises(
        release.ReleaseError, match=r"already exists \(refs/heads/release/v0\.3\.0\)"
    ):
        release.ensure_new("0.3.0", REFS, CHANGELOG)
    with pytest.raises(release.ReleaseError, match=r"already exists \(refs/tags/v0\.1\.0\)"):
        release.ensure_new("0.1.0", REFS, "")
    with pytest.raises(
        release.ReleaseError, match=r"^Version 0\.1\.0 is already in CHANGELOG\.md\.$"
    ):
        release.ensure_new("0.1.0", [], CHANGELOG)


def test_a_free_version_is_accepted_and_unrelated_refs_are_ignored() -> None:
    release.ensure_new("0.4.0", REFS + ["", "   "], CHANGELOG)
    release.ensure_new("0.1.1", REFS, CHANGELOG)  # préfixe d'une autre version : pas un doublon
    with pytest.raises(release.ReleaseError, match="^Invalid version: "):
        release.ensure_new("0.4", REFS, CHANGELOG)


def test_lock_version() -> None:
    lock = "\n".join(
        [
            "[[package]]",
            'name = "httpx"',
            'version = "0.28.1"',
            "",
            "[[package]]",
            'name = "demo"',
            'version = "0.2.0"',
            "",
        ]
    )

    assert release.lock_version(lock, "demo") == "0.2.0"
    with pytest.raises(release.ReleaseError, match="^Package demo is missing from the lock file"):
        release.lock_version('[[package]]\nname = "httpx"\nversion = "1"\n', "demo")
    with pytest.raises(release.ReleaseError, match="^Package patchwork is missing"):
        release.lock_version(lock, "patchwork")  # un autre nom n'est jamais deviné


def test_the_distribution_name_is_read_from_pyproject_and_normalized_like_uv_lock() -> None:
    assert release.read_project_name(PYPROJECT) == "demo"
    assert release.read_project_name('[project]\nname = "patchwork-scan"\n') == "patchwork-scan"
    assert release.read_project_name('[project]\nname = "Patchwork_Scan.Tool"\n') == (
        "patchwork-scan-tool"
    )
    for text, message in (
        ("[tool.x]\ny = 1\n", "^Name not found in the "),
        ("[project]\nversion = '0.1.0'\n", "^Name not found in the "),
        ("pas du toml [", "^Name not found in the "),
        ('[project]\nname = ""\n', "^Invalid name in the "),
        ('[project]\nname = "-bad"\n', "^Invalid name in the "),
        ('[project]\nname = "a b"\n', "^Invalid name in the "),
        ("[project]\nname = 3\n", "^Invalid name in the "),
    ):
        with pytest.raises(release.ReleaseError, match=message):
            release.read_project_name(text)


def test_the_next_release_pr_finds_the_project_entry_of_the_real_uv_lock() -> None:
    """Le workflow Release PR lit le nom dans pyproject.toml puis l'entrée correspondante d'uv.lock.

    Preuve sur les vrais fichiers du dépôt : la distribution y est trouvée, et la prochaine
    version (0.5.1 ici) ne modifie qu'une seule ligne d'uv.lock.
    """
    root = Path(__file__).parent.parent.parent
    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
    lock = (root / "uv.lock").read_text(encoding="utf-8")
    name = release.read_project_name(pyproject)
    current = release.read_project_version(pyproject)

    assert name == "patchwork-scan"
    assert release.lock_version(lock, name) == current  # ce que fait « check-lock »
    updated = release.set_lock_version(lock, "9.8.7", name)  # ce que fait « assess »
    changed = [
        (before, after)
        for before, after in zip(lock.splitlines(), updated.splitlines(), strict=True)
        if before != after
    ]
    assert changed == [(f'version = "{current}"', 'version = "9.8.7"')]
    assert release.lock_version(updated, name) == "9.8.7"
    assert release.run(
        ["check-lock", "--version", current, "--pyproject", str(root / "pyproject.toml"),
         "--lock", str(root / "uv.lock")]
    ) == f"uv.lock is up to date ({current})."  # fmt: skip


# --- Commandes ---


@pytest.fixture
def files(tmp_path: Path) -> dict[str, str]:
    pyproject, changelog, lock = (tmp_path / name for name in ("p.toml", "c.md", "l.lock"))
    pyproject.write_text(PYPROJECT, encoding="utf-8")
    changelog.write_text(CHANGELOG, encoding="utf-8")
    lock.write_text('[[package]]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
    return {"pyproject": str(pyproject), "changelog": str(changelog), "lock": str(lock)}


def options(files: dict[str, str]) -> list[str]:
    return [
        "--pyproject",
        files["pyproject"],
        "--changelog",
        files["changelog"],
        "--lock",
        files["lock"],
    ]


@pytest.mark.parametrize(
    ("level", "expected"), [("patch", "0.1.1"), ("minor", "0.2.0"), ("major", "1.0.0")]
)
def test_next_command(files, level: str, expected: str) -> None:
    assert release.run(["next", "--bump", level, *options(files)]) == expected


def test_apply_updates_both_files_and_nothing_else(files) -> None:
    result = release.run(["apply", "--version", "0.2.0", "--date", "2026-12-06", *options(files)])

    assert result == "0.1.0 -> 0.2.0"
    assert (
        release.read_project_version(Path(files["pyproject"]).read_text(encoding="utf-8"))
        == "0.2.0"
    )
    assert "## [0.2.0] - 2026-12-06" in Path(files["changelog"]).read_text(encoding="utf-8")
    assert (
        Path(files["lock"]).read_text(encoding="utf-8").count("0.1.0") == 1
    )  # uv lock s'en charge


@pytest.mark.parametrize("version", ["0.1.0", "0.0.9", "0.1", "v0.2.0", "1.0.0-rc1"])
def test_apply_refuses_the_current_older_or_invalid_versions(files, version: str) -> None:
    before = Path(files["pyproject"]).read_text(encoding="utf-8")

    with pytest.raises(release.ReleaseError):
        release.run(["apply", "--version", version, "--date", "2026-12-06", *options(files)])

    assert Path(files["pyproject"]).read_text(encoding="utf-8") == before


@pytest.mark.parametrize("date_text", ["2026-13-01", "06/12/2026", "2026-12-6", "", "demain"])
def test_apply_refuses_an_invalid_date_without_touching_files(files, date_text: str) -> None:
    before = Path(files["changelog"]).read_text(encoding="utf-8")

    with pytest.raises(release.ReleaseError, match=r"^Invalid date: .* \(YYYY-MM-DD\)\.$"):
        release.run(["apply", "--version", "0.2.0", "--date", date_text, *options(files)])

    assert Path(files["changelog"]).read_text(encoding="utf-8") == before


def test_apply_changes_nothing_if_the_changelog_is_refused(files) -> None:
    Path(files["changelog"]).write_text("# vide\n", encoding="utf-8")
    before = Path(files["pyproject"]).read_text(encoding="utf-8")

    with pytest.raises(release.ReleaseError):
        release.run(["apply", "--version", "0.2.0", "--date", "2026-12-06", *options(files)])

    assert Path(files["pyproject"]).read_text(encoding="utf-8") == before


def test_check_new_and_check_lock_commands(files) -> None:
    available = release.run(["check-new", "--version", "0.2.0", *options(files)], stdin=REFS)
    assert available == "Version 0.2.0 is available."
    with pytest.raises(release.ReleaseError, match=r"^Version 0\.3\.0 already exists"):
        release.run(["check-new", "--version", "0.3.0", *options(files)], stdin=REFS)
    locked = release.run(["check-lock", "--version", "0.1.0", *options(files)])
    assert locked == "uv.lock is up to date (0.1.0)."
    with pytest.raises(
        release.ReleaseError, match=r"0\.1\.0 instead of 0\.2\.0: run uv lock again"
    ):
        release.run(["check-lock", "--version", "0.2.0", *options(files)])


def test_main_returns_a_clear_error_and_a_status_code(files, capsys, monkeypatch) -> None:
    assert release.main(["next", "--bump", "major", *options(files)]) == 0
    assert capsys.readouterr().out.strip() == "1.0.0"
    assert release.main(["next", "--bump", "huge", *options(files)]) == 1
    assert capsys.readouterr().err.startswith("Error: Invalid level: ")
    monkeypatch.setattr(sys, "stdin", io.StringIO("\n".join(REFS)))
    assert release.main(["check-new", "--version", "0.3.0", *options(files)]) == 1
    assert capsys.readouterr().err.startswith("Error: Version 0.3.0 already exists")


def test_the_real_repository_files_can_be_planned_without_changes() -> None:
    current = release.read_project_version((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    assert release.run(
        ["next", "--bump", "patch", "--pyproject", str(ROOT / "pyproject.toml")]
    ) == (release.bump(current, "patch"))
    assert release.UNRELEASED in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
