"""README, SECURITY and CONTRIBUTING exist in English and in French and link to each other."""

from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent.parent


@pytest.mark.parametrize("stem", ["README", "SECURITY", "CONTRIBUTING"])
def test_each_documentation_pair_exists_and_links_both_ways(stem: str) -> None:
    english = ROOT / f"{stem}.md"
    french = ROOT / f"{stem}.fr.md"

    assert english.is_file(), f"{english.name} is missing"
    assert french.is_file(), f"{french.name} is missing"
    assert f"[Français]({french.name})" in english.read_text(encoding="utf-8")
    assert f"[English]({english.name})" in french.read_text(encoding="utf-8")
