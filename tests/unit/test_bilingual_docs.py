"""The bilingual documents exist in English and in French and link to each other.

Pairs: ``README``, ``SECURITY``, ``CONTRIBUTING`` and ``CODE_OF_CONDUCT`` (``X.md`` in English,
``X.fr.md`` in French), and every French design document in ``docs/fr/`` (its English version is
``docs/<name>.md``).
"""

from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent.parent
FRENCH_DOCS = sorted((ROOT / "docs" / "fr").glob("*.md"))


@pytest.mark.parametrize("stem", ["README", "SECURITY", "CONTRIBUTING", "CODE_OF_CONDUCT"])
def test_each_documentation_pair_exists_and_links_both_ways(stem: str) -> None:
    english = ROOT / f"{stem}.md"
    french = ROOT / f"{stem}.fr.md"

    assert english.is_file(), f"{english.name} is missing"
    assert french.is_file(), f"{french.name} is missing"
    assert f"[Français]({french.name})" in english.read_text(encoding="utf-8")
    assert f"[English]({english.name})" in french.read_text(encoding="utf-8")


def test_the_french_design_documents_are_found() -> None:
    assert {path.name for path in FRENCH_DOCS} >= {
        "scope.md",
        "ethics-and-legal.md",
        "testing.md",
    }


@pytest.mark.parametrize("french", FRENCH_DOCS, ids=lambda path: path.name)
def test_each_french_design_document_has_an_english_version_and_links_both_ways(
    french: Path,
) -> None:
    english = ROOT / "docs" / french.name

    assert english.is_file(), f"docs/{english.name} is missing"
    # The language selector is on line 3, right under the title.
    assert english.read_text(encoding="utf-8").splitlines()[2] == (
        f"English | [Français](fr/{french.name})"
    )
    assert french.read_text(encoding="utf-8").splitlines()[2] == (
        f"[English](../{english.name}) | Français"
    )
