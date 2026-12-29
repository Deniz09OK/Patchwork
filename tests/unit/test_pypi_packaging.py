"""Métadonnées PyPI et README de pypi.org : analyse statique de pyproject.toml, aucun réseau.

La construction réelle (wheel, sdist, METADATA) est vérifiée par le job « build » de
``publish.yml`` ; ces tests protègent la configuration qui la pilote.
"""

import re
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parent.parent.parent
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
PROJECT = PYPROJECT["project"]
HOOK = PYPROJECT["tool"]["hatch"]["metadata"]["hooks"]["fancy-pypi-readme"]
README = (ROOT / "README.md").read_text(encoding="utf-8")
GITHUB = "https://github.com/Deniz09OK/Patchwork"
VERSION = PROJECT["version"]
TAG = f"v{VERSION}"  # les liens du README de PyPI sont épinglés sur le tag de la version
LINK = re.compile(r"\]\(([^)\s]+)\)")
IMAGE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)\)")
RAW = "https://raw.githubusercontent.com/Deniz09OK/Patchwork"
# The only images that are not files of the repository: they show the present state, on GitHub and
# on PyPI.
BADGES = [
    f"{GITHUB}/actions/workflows/ci.yml/badge.svg?branch=main",
    "https://img.shields.io/pypi/v/patchwork-scan",
    "https://img.shields.io/pypi/pyversions/patchwork-scan",
    "https://img.shields.io/pypi/l/patchwork-scan",
]


def ci_jobs() -> dict[str, Any]:
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text("utf-8"))
    jobs: dict[str, Any] = workflow["jobs"]
    return jobs


def ci_job() -> dict[str, Any]:
    job: dict[str, Any] = ci_jobs()["quality"]
    return job


def ci_python_versions() -> set[str]:
    """The versions of every job: written in the step, or given by the ``python`` matrix."""
    versions: set[str] = set()
    for job in ci_jobs().values():
        for step in job["steps"]:
            asked = step.get("with", {}).get("python-version")
            if asked == "${{ matrix.python }}":
                versions.update(job["strategy"]["matrix"]["python"])
            elif asked is not None:
                versions.add(str(asked))
    return versions


def pypi_readme(text: str) -> str:
    """Applique les substitutions du hook, dans l'ordre, comme hatch-fancy-pypi-readme.

    Le plugin remplace ensuite ``$HFPR_PACKAGE_NAME`` et ``$HFPR_VERSION`` dans le texte final
    (``_builder.build_text``, version 25.1.0), donc aussi dans les remplacements ci-dessus.
    """
    for substitution in HOOK["substitutions"]:
        flags = re.IGNORECASE if substitution.get("ignore-case") else 0
        text = re.sub(substitution["pattern"], substitution["replacement"], text, flags=flags)
    return text.replace("$HFPR_PACKAGE_NAME", PROJECT["name"]).replace("$HFPR_VERSION", VERSION)


# --- Construction ---------------------------------------------------------------------------------


def test_the_readme_comes_from_the_fancy_pypi_readme_hook() -> None:
    assert "readme" in PROJECT["dynamic"] and "readme" not in PROJECT
    assert HOOK["content-type"] == "text/markdown"
    assert HOOK["fragments"] == [{"path": "README.md"}]  # le README du dépôt, tel quel
    assert any(
        item.startswith("hatch-fancy-pypi-readme") for item in PYPROJECT["build-system"]["requires"]
    )


def test_every_build_requirement_has_a_bounded_range() -> None:
    for requirement in PYPROJECT["build-system"]["requires"]:
        assert ">=" in requirement and "<" in requirement, requirement


def test_the_wheel_ships_the_knowledge_base_and_only_the_patchwork_package() -> None:
    wheel = PYPROJECT["tool"]["hatch"]["build"]["targets"]["wheel"]

    assert wheel["packages"] == ["src/patchwork"]
    assert wheel["force-include"] == {"knowledge": "patchwork/knowledge"}


# --- Métadonnées ----------------------------------------------------------------------------------


def test_the_license_is_an_spdx_expression_and_there_is_no_license_classifier() -> None:
    assert PROJECT["license"] == "MIT"
    assert not [item for item in PROJECT["classifiers"] if item.startswith("License ::")]


def test_the_python_classifiers_are_exactly_the_versions_tested_by_the_ci() -> None:
    versions = {
        item.rsplit(" :: ", 1)[1]
        for item in PROJECT["classifiers"]
        if re.fullmatch(r"Programming Language :: Python :: 3\.\d+", item)
    }

    assert versions == ci_python_versions()
    assert "Programming Language :: Python :: 3 :: Only" in PROJECT["classifiers"]
    assert PROJECT["requires-python"] == f">={min(ci_python_versions())}"


def test_the_operating_system_classifiers_are_the_ones_tested_by_the_ci() -> None:
    tested = {
        "ubuntu-latest": "Operating System :: POSIX :: Linux",
        "windows-latest": "Operating System :: Microsoft :: Windows",
    }
    declared = {item for item in PROJECT["classifiers"] if item.startswith("Operating System ::")}

    assert declared == {tested[os] for os in ci_job()["strategy"]["matrix"]["os"]}


def test_the_development_status_is_the_one_the_readme_announces() -> None:
    assert "**Status: pre-alpha" in README
    assert "Development Status :: 2 - Pre-Alpha" in PROJECT["classifiers"]
    assert len([c for c in PROJECT["classifiers"] if c.startswith("Development Status")]) == 1


def test_the_project_declares_a_console_security_tool() -> None:
    classifiers = PROJECT["classifiers"]

    assert "Environment :: Console" in classifiers and "Topic :: Security" in classifiers
    assert any(item.startswith("Intended Audience ::") for item in classifiers)
    assert PROJECT["keywords"] and all(word == word.lower() for word in PROJECT["keywords"])


def test_the_project_urls_point_to_the_repository() -> None:
    urls = PROJECT["urls"]

    assert set(urls) == {"Homepage", "Documentation", "Changelog", "Issues", "Repository"}
    assert all(value.startswith(f"{GITHUB}") for value in urls.values())
    assert urls["Documentation"] == f"{GITHUB}/tree/main/docs"
    assert urls["Changelog"] == f"{GITHUB}/blob/main/CHANGELOG.md"
    assert urls["Issues"] == f"{GITHUB}/issues"


# --- README affiché sur PyPI ----------------------------------------------------------------------


def test_the_repository_readme_keeps_its_relative_links() -> None:
    assert "](docs/scope.md)" in README and "](CHANGELOG.md)" in README
    assert not re.search(rf"{GITHUB}/(blob|tree)/", README)  # ni main, ni un tag : relatifs
    assert "$HFPR" not in README


def test_the_readme_links_are_pinned_to_the_version_tag_and_not_to_main() -> None:
    # La page PyPI d'une version est figée : ses liens montrent la documentation de cette version.
    # Seuls les liens vivants de project.urls (Documentation, Changelog) restent sur main.
    for substitution in HOOK["substitutions"]:
        assert "/v$HFPR_VERSION/" in substitution["replacement"], substitution
        assert "/main/" not in substitution["replacement"], substitution
    assert PROJECT["urls"]["Documentation"].endswith("/tree/main/docs")


def test_the_version_placeholder_is_replaced_in_the_final_readme() -> None:
    result = pypi_readme(README)

    assert "$HFPR" not in result
    assert f"{GITHUB}/blob/{TAG}/CHANGELOG.md" in result
    assert f"{GITHUB}/tree/{TAG}/docs/" in result


def test_the_pypi_readme_has_no_relative_link_or_anchor_left() -> None:
    links = LINK.findall(pypi_readme(README))
    relative = [item for item in links if not re.match(r"https?://|mailto:", item)]

    assert links and relative == []  # un lien relatif serait cassé sur pypi.org
    assert not [item for item in LINK.findall(README) if item.startswith("#")]


@pytest.mark.parametrize("name", ["README.md", "README.fr.md"])
def test_each_readme_image_has_an_alternative_text_and_an_existing_file(name: str) -> None:
    text = (ROOT / name).read_text(encoding="utf-8")
    images = IMAGE.findall(text)

    # Toute autre écriture (<img>, titre après l'adresse) échapperait à la réécriture pour PyPI.
    assert len(images) == text.count("![") >= 1 and "<img" not in text
    for alternative, path in images:
        assert len(alternative.split()) >= 3, f"texte alternatif trop court : {alternative!r}"
        if path not in BADGES:
            assert not re.match(r"https?://|/", path) and (ROOT / path).is_file(), path


@pytest.mark.parametrize("name", ["README.md", "README.fr.md"])
def test_each_readme_begins_with_the_badges_and_each_one_is_a_link(name: str) -> None:
    text = (ROOT / name).read_text(encoding="utf-8")
    linked = re.findall(r"^\[!\[[^\]]+\]\(([^)\s]+)\)\]\(([^)\s]+)\)$", text, re.MULTILINE)

    assert linked == [
        (BADGES[0], f"{GITHUB}/actions/workflows/ci.yml"),
        (BADGES[1], "https://pypi.org/project/patchwork-scan/"),
        (BADGES[2], "https://pypi.org/project/patchwork-scan/"),
        (BADGES[3], "LICENSE"),
    ]
    assert text.index(BADGES[3]) < text.index("\n> ")  # above the first sentence


def test_each_readme_image_becomes_a_raw_url_pinned_to_the_version_tag() -> None:
    before = [path for _, path in IMAGE.findall(README)]
    after = [url for _, url in IMAGE.findall(pypi_readme(README))]

    assert set(before) > set(BADGES)
    assert after == [path if path in BADGES else f"{RAW}/{TAG}/{path}" for path in before]


def test_the_image_rule_leaves_the_links_to_their_own_rules() -> None:
    result = pypi_readme(
        "![a b](docs/x.gif) [![c](docs/y.png)](docs/) [d](docs/x.gif) ![e](https://x.invalid/z.png)"
    )

    assert result == (
        f"![a b]({RAW}/{TAG}/docs/x.gif) [![c]({RAW}/{TAG}/docs/y.png)]({GITHUB}/tree/{TAG}/docs/) "
        f"[d]({GITHUB}/blob/{TAG}/docs/x.gif) ![e](https://x.invalid/z.png)"
    )


def test_files_are_rewritten_to_blob_links_and_folders_to_tree_links() -> None:
    result = pypi_readme(
        "[a](docs/scope.md) [b](docs/) [c](README.fr.md#titre) [d](https://example.org/x/) "
        "[e](#ancre) [f](mailto:a@b.c) [g](docs/fr/) [h](LICENSE)"
    )

    assert result == (
        f"[a]({GITHUB}/blob/{TAG}/docs/scope.md) [b]({GITHUB}/tree/{TAG}/docs/) "
        f"[c]({GITHUB}/blob/{TAG}/README.fr.md#titre) [d](https://example.org/x/) "
        f"[e](#ancre) [f](mailto:a@b.c) [g]({GITHUB}/tree/{TAG}/docs/fr/) "
        f"[h]({GITHUB}/blob/{TAG}/LICENSE)"
    )


def test_every_rewritten_link_points_to_an_existing_file_or_folder() -> None:
    rewritten = [
        item
        for item in LINK.findall(pypi_readme(README))
        if re.match(rf"{GITHUB}/(blob|tree)/", item)
    ]

    assert len(rewritten) >= 10
    for item in rewritten:
        found = re.fullmatch(rf"{GITHUB}/(blob|tree)/{TAG}/([^#?]*)", item)
        assert found, f"{item} n'est pas épinglé sur {TAG}"
        kind, path = found.groups()
        target = ROOT / path  # le fichier doit exister dans le dépôt, donc au tag de la release
        assert target.is_file() if kind == "blob" else target.is_dir(), item
