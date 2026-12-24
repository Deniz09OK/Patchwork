"""Garde-fous du tag d'une version publiée : version exacte, journal, tag absent, jamais déplacé."""

from pathlib import Path

import pytest

from tests.unit.test_release import CHANGELOG, PYPROJECT, release

ROOT = Path(__file__).parent.parent.parent
PUBLISHED = PYPROJECT.replace('version = "0.1.0"', 'version = "0.2.0"')
RELEASED = CHANGELOG.replace("## [0.1.0] - 2026-12-05", "## [0.2.0] - 2026-12-05")
REFS = ["1\trefs/heads/main", "2\trefs/tags/v0.1.0", "3\trefs/tags/v0.1.0^{}"]


def check(version="0.2.0", pyproject=PUBLISHED, changelog=RELEASED, refs=REFS) -> str:
    return release.check_tag(version, pyproject, changelog, refs)


def test_a_published_version_gets_an_annotated_style_name() -> None:
    assert check() == "v0.2.0"
    assert release.tag_name("10.20.30") == "v10.20.30"


@pytest.mark.parametrize(
    "version",
    [
        "",
        "0.2",
        "v0.2.0",
        "0.2.0-rc1",
        "0.2.0+build",
        "02.0.0",
        " 0.2.0",
        "0.2.0\n",
        "latest",
        "０.２.０",
    ],
)
def test_an_invalid_version_is_refused(version: str) -> None:
    with pytest.raises(release.ReleaseError, match="^Invalid version: "):
        check(version=version)


@pytest.mark.parametrize("version", ["0.1.0", "0.2.1", "0.3.0", "1.0.0"])
def test_the_version_must_equal_pyproject_exactly(version: str) -> None:
    changelog = RELEASED + f"\n## [{version}] - 2026-12-06\n"

    with pytest.raises(
        release.ReleaseError, match="the tag must match the version of main exactly"
    ):
        check(version=version, changelog=changelog)


def test_the_changelog_must_have_the_matching_section() -> None:
    with pytest.raises(release.ReleaseError, match=r"has no section for version 0\.2\.0"):
        check(changelog=CHANGELOG)  # seule la section 0.1.0 existe
    with pytest.raises(release.ReleaseError, match=r"has no section for version 0\.2\.0"):
        check(changelog=RELEASED.replace("## [0.2.0]", "### [0.2.0]"))
    with pytest.raises(release.ReleaseError, match=r"has no section for version 0\.2\.0"):
        check(changelog=RELEASED.replace("## [0.2.0]", "## [Unreleased] 0.2.0"))


@pytest.mark.parametrize(
    "line", ["9\trefs/tags/v0.2.0", "9\trefs/tags/v0.2.0^{}", "  9   refs/tags/v0.2.0  "]
)
def test_an_existing_tag_is_refused_never_moved(line: str) -> None:
    with pytest.raises(release.ReleaseError, match=r"^Tag v0\.2\.0 already exists"):
        check(refs=[*REFS, line])


def test_other_refs_do_not_block_a_tag() -> None:
    other = ["1\trefs/heads/v0.2.0", "2\trefs/tags/v0.2.1", "3\trefs/tags/release-0.2.0", "", "  "]

    assert check(refs=other) == "v0.2.0"


def test_a_malformed_pyproject_is_refused() -> None:
    with pytest.raises(release.ReleaseError):
        check(pyproject="[project]\nname = 'x'\n")


def test_the_command_reads_files_and_returns_the_tag_name(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(PUBLISHED, encoding="utf-8")
    (tmp_path / "CHANGELOG.md").write_text(RELEASED, encoding="utf-8")
    (tmp_path / "refs.txt").write_text("\n".join(REFS) + "\n", encoding="utf-8")
    arguments = [
        "check-tag", "--version", "0.2.0", "--refs", str(tmp_path / "refs.txt"),
        "--pyproject", str(tmp_path / "pyproject.toml"),
        "--changelog", str(tmp_path / "CHANGELOG.md"),
    ]  # fmt: skip

    assert release.run(arguments) == "v0.2.0"
    (tmp_path / "refs.txt").write_text("1\trefs/tags/v0.2.0\n", encoding="utf-8")
    with pytest.raises(release.ReleaseError, match=r"^Tag v0\.2\.0 already exists"):
        release.run(arguments)


def test_main_returns_a_clear_error_and_a_status_code(tmp_path: Path, capsys) -> None:
    (tmp_path / "refs.txt").write_text("", encoding="utf-8")
    arguments = [
        "check-tag", "--version", "9.9.9", "--refs", str(tmp_path / "refs.txt"),
        "--pyproject", str(ROOT / "pyproject.toml"),
        "--changelog", str(ROOT / "CHANGELOG.md"),
    ]  # fmt: skip

    assert release.main(arguments) == 1
    assert capsys.readouterr().err.startswith("Error: pyproject.toml says ")


def test_the_current_repository_state_can_be_tagged_when_nothing_exists_yet(tmp_path: Path) -> None:
    current = release.read_project_version((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    (tmp_path / "refs.txt").write_text("1\trefs/heads/main\n", encoding="utf-8")

    name = release.run(
        [
            "check-tag",
            "--version",
            current,
            "--refs",
            str(tmp_path / "refs.txt"),
            "--pyproject",
            str(ROOT / "pyproject.toml"),
            "--changelog",
            str(ROOT / "CHANGELOG.md"),
        ]  # fmt: skip
    )

    assert name == f"v{current}"
