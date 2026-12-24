"""Contrôle des distributions avant PyPI : wheel et sdist factices, aucun réseau, aucune build."""

import importlib.util
import io
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent.parent
spec = importlib.util.spec_from_file_location("check_dist_tool", ROOT / "tools" / "check_dist.py")
assert spec is not None and spec.loader is not None
check_dist = importlib.util.module_from_spec(spec)
sys.modules["check_dist_tool"] = check_dist
spec.loader.exec_module(check_dist)

NAME, VERSION = "patchwork-scan", "0.5.1"
STEM = "patchwork_scan-0.5.1"
PYPROJECT = f'[project]\nname = "{NAME}"\nversion = "{VERSION}"\n'
KNOWLEDGE = ("components/express.yaml", "config/exp-git-head.yaml", "cves/cve-1.yaml")
GITHUB = "https://github.com/Deniz09OK/Patchwork"
# README de PyPI conforme : les liens GitHub sont épinglés sur le tag « v » + version.
README = f"[docs]({GITHUB}/tree/v{VERSION}/docs/) et [licence](https://x.invalid/)"


def metadata(*, name: str = NAME, version: str = VERSION, readme: str = README) -> str:
    return (
        f"Metadata-Version: 2.5\nName: {name}\nVersion: {version}\n"
        f"Description-Content-Type: text/markdown\n\n{readme}\n"
    )


def make_wheel(folder: Path, *, files: dict[str, str | None] | None = None, **options: str) -> Path:
    """Wheel factice ; ``files`` ajoute des fichiers, ou retire ceux dont la valeur est None."""
    content: dict[str, str | None] = {
        "patchwork/__init__.py": "",
        **{f"patchwork/knowledge/{item}": "x: 1\n" for item in KNOWLEDGE},
        f"{STEM}.dist-info/METADATA": metadata(**options),
        f"{STEM}.dist-info/WHEEL": "Wheel-Version: 1.0\n",
        **(files or {}),
    }
    path = folder / f"{STEM}-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as archive:
        for name, text in content.items():
            if text is not None:
                archive.writestr(name, text)
    return path


def make_sdist(folder: Path, *, with_info: bool = True, **options: str) -> Path:
    path = folder / f"{STEM}.tar.gz"
    with tarfile.open(path, "w:gz") as archive:
        if with_info:
            data = metadata(**options).encode("utf-8")
            info = tarfile.TarInfo(f"{STEM}/PKG-INFO")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return path


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    for item in KNOWLEDGE:
        target = tmp_path / "knowledge" / item
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("x: 1\n", encoding="utf-8")
    (tmp_path / "dist").mkdir()
    return tmp_path


def check(repo: Path, tag: str | None = None):  # type: ignore[no-untyped-def]
    return check_dist.check_distributions(repo / "dist", PYPROJECT, repo / "knowledge", tag)


def good(repo: Path) -> None:
    make_wheel(repo / "dist")
    make_sdist(repo / "dist")


def test_a_conforming_wheel_and_sdist_have_no_problem(repo: Path) -> None:
    good(repo)

    result = check(repo)

    assert result.problems == []
    assert any(": 3 files of the knowledge base." in note for note in result.notes)
    assert any(": 1 GitHub links of the README pinned to v0.5.1." in note for note in result.notes)


def test_the_release_tag_must_be_v_plus_the_package_version(repo: Path) -> None:
    good(repo)

    assert check(repo, "v0.5.1").problems == []
    for wrong in ("v0.5.0", "0.5.1", "V0.5.1", "v0.5.1 ", "v0.5.10", ""):
        problems = check(repo, wrong).problems
        assert len(problems) == 1 and "does not match the package version" in problems[0], wrong


def test_the_github_links_of_the_pypi_readme_must_be_pinned_to_the_version_tag(repo: Path) -> None:
    make_sdist(repo / "dist")
    for wrong in ("main", "master", "v0.5.0", "v0.5.10", "0.5.1", "V0.5.1"):
        for kind in ("blob", "tree"):
            readme = f"[a]({GITHUB}/{kind}/{wrong}/docs/ai.md) [b]({GITHUB}/tree/v0.5.1/docs/)"
            make_wheel(repo / "dist", readme=readme)

            problems = check(repo).problems

            assert len(problems) == 1, (wrong, kind)
            assert f"pinned to ['{wrong}'] instead of tag v0.5.1" in problems[0], (wrong, kind)


def test_a_valid_release_tag_means_the_links_point_to_that_exact_tag(repo: Path) -> None:
    good(repo)

    result = check(repo, "v0.5.1")

    assert result.problems == []
    assert any("GitHub links of the README pinned to v0.5.1" in note for note in result.notes)
    # un tag qui n'est pas « v » + version est refusé une fois, sans doublon sur les liens
    assert len(check(repo, "v0.5.0").problems) == 1


def test_only_github_file_and_folder_links_are_checked_for_the_tag(repo: Path) -> None:
    make_sdist(repo / "dist")
    readme = (
        f"[i]({GITHUB}/issues/new/choose) [p]({GITHUB}/pull/1) "
        "[x](https://example.org/blob/main/a) [g](https://gitlab.com/o/r/-/blob/main/a) "
        "[m](mailto:a@b.c)"
    )
    make_wheel(repo / "dist", readme=readme)

    result = check(repo)

    assert result.problems == []
    assert not any("GitHub links" in note for note in result.notes)  # rien à épingler


def test_the_github_refs_are_read_from_blob_and_tree_links_only() -> None:
    text = (
        f"[a]({GITHUB}/blob/v1.0.0/x.md#t) [b]({GITHUB}/tree/main/) [c]({GITHUB}/issues) "
        "[d](https://github.com/o/r/blob/dev/f.py?plain=1) [e](docs/a.md)"
    )

    assert check_dist.github_refs(text) == ["v1.0.0", "main", "dev"]


def test_a_wheel_with_another_version_or_name_is_refused(repo: Path) -> None:
    make_sdist(repo / "dist")
    make_wheel(repo / "dist", version="0.5.0")
    assert any("Version is '0.5.0', expected '0.5.1'" in item for item in check(repo).problems)

    make_wheel(repo / "dist", name="patchwork")  # l'autre projet de PyPI
    assert any(
        "Name is 'patchwork', expected 'patchwork-scan'" in item for item in check(repo).problems
    )


def test_the_file_names_must_follow_the_distribution_and_the_version(repo: Path) -> None:
    good(repo)
    (repo / "dist" / f"{STEM}-py3-none-any.whl").rename(
        repo / "dist" / "patchwork-0.5.1-py3-none-any.whl"
    )
    (repo / "dist" / f"{STEM}.tar.gz").rename(repo / "dist" / "patchwork-0.5.1.tar.gz")

    problems = check(repo).problems

    assert any(": expected patchwork_scan-0.5.1-py3-none-any.whl." in item for item in problems)
    assert any(": expected patchwork_scan-0.5.1.tar.gz." in item for item in problems)


def test_the_knowledge_base_must_be_in_the_wheel_exactly_as_in_the_repository(repo: Path) -> None:
    make_sdist(repo / "dist")
    make_wheel(
        repo / "dist",
        files={
            f"patchwork/knowledge/{KNOWLEDGE[0]}": None,  # un fichier de la base manque
            "patchwork/knowledge/extra.yaml": "x: 1\n",  # un fichier en trop
        },
    )

    problems = check(repo).problems

    assert len(problems) == 1
    assert "missing: ['components/express.yaml'], extra: ['extra.yaml']" in problems[0]


def test_a_wheel_without_any_knowledge_file_is_refused(repo: Path) -> None:
    make_sdist(repo / "dist")
    with zipfile.ZipFile(repo / "dist" / f"{STEM}-py3-none-any.whl", "w") as archive:
        archive.writestr("patchwork/__init__.py", "")
        archive.writestr(f"{STEM}.dist-info/METADATA", metadata())

    assert any("patchwork/knowledge/ is missing." in item for item in check(repo).problems)


def test_a_relative_link_or_an_anchor_in_the_pypi_readme_is_refused(repo: Path) -> None:
    make_sdist(repo / "dist")
    for readme in ("[a](docs/scope.md)", "[b](README.fr.md)", "[c](#titre)", "[d](docs/)"):
        make_wheel(repo / "dist", readme=readme)
        problems = check(repo).problems
        assert len(problems) == 1 and "relative links in the PyPI README" in problems[0], readme


RAW = "https://raw.githubusercontent.com/Deniz09OK/Patchwork"


@pytest.mark.parametrize(
    ("image", "expected"),
    [
        ("docs/demo/demo.gif", "PyPI README, relative image: "),
        ("/docs/demo/demo.gif", "PyPI README, relative image: "),
        (f"{GITHUB}/blob/v0.5.1/docs/demo/demo.gif", "image pointing to an HTML page of GitHub"),
        (f"{RAW}/main/docs/demo/demo.gif", "image pinned to main instead of tag v0.5.1"),
        (f"{RAW}/v0.5.0/docs/demo/demo.gif", "image pinned to v0.5.0 instead of tag v0.5.1"),
        (f"{RAW}/v0.5.10/docs/demo/demo.gif", "image pinned to v0.5.10 instead of tag v0.5.1"),
    ],
)
def test_a_broken_or_unpinned_image_in_the_pypi_readme_is_refused(
    repo: Path, image: str, expected: str
) -> None:
    make_sdist(repo / "dist")
    make_wheel(repo / "dist", readme=f"![demo]({image}) [docs]({GITHUB}/tree/v0.5.1/docs/)")

    problems = check(repo).problems

    assert len(problems) == 1 and expected in problems[0], problems


def test_a_raw_image_pinned_to_the_version_tag_is_accepted(repo: Path) -> None:
    make_sdist(repo / "dist")
    image = f"{RAW}/v0.5.1/docs/demo/demo.gif"
    make_wheel(repo / "dist", readme=f"![demo]({image}) ![other](https://x.invalid/a.png)")

    result = check(repo)

    assert result.problems == []
    assert any(image in note for note in result.notes)


def test_absolute_and_mail_links_are_accepted(repo: Path) -> None:
    make_sdist(repo / "dist")
    make_wheel(
        repo / "dist", readme="[a](https://x.invalid/a) [b](http://x.invalid) [c](mailto:a@b.c)"
    )

    assert check(repo).problems == []


def test_only_the_patchwork_package_may_be_at_the_root_of_the_wheel(repo: Path) -> None:
    make_sdist(repo / "dist")
    make_wheel(repo / "dist", files={"tests/test_x.py": "", "knowledge/a.yaml": "x: 1\n"})

    problems = check(repo).problems

    assert len(problems) == 1 and "unexpected content at the root" in problems[0]


def test_the_sdist_needs_a_matching_pkg_info(repo: Path) -> None:
    make_wheel(repo / "dist")
    make_sdist(repo / "dist", with_info=False)
    assert any("/PKG-INFO not found." in item for item in check(repo).problems)

    make_sdist(repo / "dist", version="0.5.0")
    assert any(
        "Sdist" in item and "Version is '0.5.0', expected '0.5.1'" in item
        for item in check(repo).problems
    )


def test_exactly_one_wheel_and_one_sdist_are_expected(repo: Path) -> None:
    make_wheel(repo / "dist")
    assert any("Expected one wheel and one sdist in " in item for item in check(repo).problems)

    make_sdist(repo / "dist")
    other = repo / "dist" / "patchwork_scan-0.5.0-py3-none-any.whl"
    other.write_bytes((repo / "dist" / f"{STEM}-py3-none-any.whl").read_bytes())
    assert any("found 2 wheel(s) and 1 sdist(s)" in item for item in check(repo).problems)


def test_a_corrupt_wheel_or_a_missing_knowledge_folder_is_reported(repo: Path) -> None:
    make_sdist(repo / "dist")
    (repo / "dist" / f"{STEM}-py3-none-any.whl").write_bytes(b"pas une archive")
    assert any(": unreadable archive." in item for item in check(repo).problems)

    make_wheel(repo / "dist")
    result = check_dist.check_distributions(repo / "dist", PYPROJECT, repo / "absent")
    assert any("the knowledge base cannot be checked" in item for item in result.problems)


def test_the_identity_comes_from_pyproject_and_is_normalized() -> None:
    assert check_dist.project_identity(
        '[project]\nname = "Patchwork_Scan"\nversion = "1.2.3"\n'
    ) == (
        "patchwork-scan",
        "1.2.3",
    )
    for text in (
        "[tool.x]\ny = 1\n",
        "pas du toml [",
        '[project]\nname = "a"\n',
        "[project]\nname = 1\nversion = 2\n",
    ):
        with pytest.raises(check_dist.DistError):
            check_dist.project_identity(text)


def test_the_command_line_returns_a_status_and_prints_the_problems(repo: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    (repo / "pyproject.toml").write_text(PYPROJECT, encoding="utf-8")
    arguments = [
        "--dist", str(repo / "dist"),
        "--pyproject", str(repo / "pyproject.toml"),
        "--knowledge", str(repo / "knowledge"),
    ]  # fmt: skip
    good(repo)

    assert check_dist.main([*arguments, "--tag", "v0.5.1"]) == 0
    assert "Distribution patchwork-scan 0.5.1." in capsys.readouterr().out
    assert check_dist.main([*arguments, "--tag", "v0.5.0"]) == 1
    assert capsys.readouterr().err.startswith("Error: The release tag ('v0.5.0') does not match")
    assert check_dist.main(["--pyproject", str(repo / "absent.toml"), "--dist", str(repo)]) == 1
    assert capsys.readouterr().err.startswith("Error: [Errno ")
