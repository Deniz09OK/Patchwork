"""The READMEs say what Patchwork can fix, and what the badges of the report mean.

Each line of the table "What Patchwork can fix today" is written again here, from the knowledge
base: after a new rule, or a rule that changes, the test fails until both READMEs follow.
"""

import json
import re
from collections.abc import Mapping
from datetime import date
from pathlib import Path

import pytest
from packaging.version import Version

from patchwork.cve.correlate import mapped_components
from patchwork.remediation.engine import PROBE_ENTRY_IDS
from patchwork.remediation.schema import ComponentEntry, ConfigEntry, CVEEntry
from patchwork.remediation.validate import validate_knowledge_base
from patchwork.report.view import NOTHING_TO_FIX_LABELS, RELATION_LABELS

ROOT = Path(__file__).parent.parent.parent
ENTRIES = [
    item.entry for item in validate_knowledge_base(ROOT / "knowledge", today=date.today()).entries
]
OTHERS = json.loads(
    (ROOT / "tests" / "fixtures" / "http" / "extended-signatures.json").read_text(encoding="utf-8")
)

# How the table writes the technologies that are compared with the CVEs, in its order.
NAMES = {
    "nginx": "nginx",
    "apache": "Apache HTTP Server",
    "jquery": "jQuery",
    "express": "Express",
    "drupal": "Drupal",
    "php": "PHP",
    "wordpress": "WordPress",
    "python": "Python",
}
# The last release before the end of a range, when it is not simply the previous number.
LAST_RELEASE = {"3.5.0": "3.4.1"}

ENGLISH = {
    "title": "## What Patchwork can fix today",
    "before": "before {}",
    "except": ", except the last version of each branch since {}",
    "range": "from {} to {}",
    "and": " and ",
    "only": "only for {}",
    "none": "none yet: Patchwork only looks for its CVEs",
    "others": "The {} other technologies",
    "not compared": "none: they are detected, but not compared with the CVEs",
    "exposures": "Exposures of the `active-safe` mode",
    "each": "one for each of the three: `/.git/HEAD`, `/server-status` and directory listing",
}
FRENCH = {
    "title": "## Ce que Patchwork sait corriger aujourd'hui",
    "before": "avant {}",
    "except": ", sauf la dernière version de chaque branche depuis la {}",
    "range": "de {} à {}",
    "and": " et ",
    "only": "seulement pour {}",
    "none": "aucune pour l'instant : Patchwork cherche seulement ses CVE",
    "others": "Les {} autres technologies",
    "not compared": "aucune : elles sont détectées, mais pas comparées aux CVE",
    "exposures": "Expositions du mode `active-safe`",
    "each": (
        "une pour chacune des trois : `/.git/HEAD`, `/server-status` et le listage de répertoire"
    ),
}


def last_affected(end: str) -> str:
    """The last version that a range contains, from the version where it stops."""
    if end in LAST_RELEASE:
        return LAST_RELEASE[end]
    *start, number = end.split(".")
    assert int(number) > 0, f"Add to LAST_RELEASE the last release before {end}."
    return ".".join([*start, str(int(number) - 1)])


def versions(rule: ComponentEntry, words: Mapping[str, str]) -> str:
    affected = rule.affected
    end = affected.version_end_excluding
    assert end is not None and affected.version_start_excluding is None, rule.id
    older = ""
    if rule.also_fixed_in:
        older = words["except"].format(".".join(rule.also_fixed_in[0].split(".")[:2]))
    if affected.version_start_including is None:
        return words["before"].format(end) + older
    assert not older, f"{rule.id}: no sentence for a range with a start and also_fixed_in"
    start, last = affected.version_start_including, last_affected(end)
    return start if start == last else words["range"].format(start, last)


def fix(name: str, words: Mapping[str, str]) -> str | None:
    """What the knowledge base has for a technology: its rules, else the CVEs with an entry."""
    rules = [item for item in ENTRIES if isinstance(item, ComponentEntry)]
    ranges = [
        versions(rule, words)
        for rule in sorted(rules, key=lambda rule: Version(rule.affected.version_end_excluding))
        if rule.component == name
    ]
    if ranges:
        *others, last = ranges
        return f"{', '.join(others)},{words['and']}{last}" if others else last
    cves = [
        item.id
        for item in ENTRIES
        if isinstance(item, CVEEntry) and any(fixed.component == name for fixed in item.fixed_in)
    ]
    return words["only"].format(", ".join(cves)) if cves else None


def expected_table(words: Mapping[str, str]) -> list[tuple[str, str]]:
    lines = [(NAMES[name], fix(name, words) or words["none"]) for name in NAMES]
    lines.append((words["others"].format(len(OTHERS)), words["not compared"]))
    lines.append((words["exposures"], words["each"]))
    return lines


def table(text: str, title: str) -> list[tuple[str, str]]:
    """The lines of the first table under a title, without its header."""
    _, found, section = text.partition(f"{title}\n")
    assert found, title
    rows = re.findall(r"^\| (.+?) \| (.+) \|$", section.partition("\n## ")[0], re.MULTILINE)
    return rows[1:]


@pytest.mark.parametrize(
    ("name", "words"), [("README.md", ENGLISH), ("README.fr.md", FRENCH)], ids=["en", "fr"]
)
def test_the_readme_says_what_the_knowledge_base_can_fix(
    name: str, words: Mapping[str, str]
) -> None:
    assert table((ROOT / name).read_text(encoding="utf-8"), words["title"]) == expected_table(words)


def test_the_table_has_every_technology_and_every_exposure() -> None:
    assert set(NAMES) == mapped_components()
    assert not {fixture["name"] for fixture in OTHERS} & mapped_components()
    configurations = {item.id for item in ENTRIES if isinstance(item, ConfigEntry)}
    assert configurations == set(PROBE_ENTRY_IDS.values()) and len(configurations) == 3


@pytest.mark.parametrize(
    ("name", "line", "colors", "grey"),
    [
        (
            "README.md",
            '| {} badge, "{}" |',
            ("Green", "Orange", "Red"),
            '| Grey badge, "{}", "{}" or "{}" |',
        ),
        (
            "README.fr.md",
            "| Badge {}, « {} » |",
            ("vert", "orange", "rouge"),
            "| Badge gris, « {} », « {} » ou « {} » |",
        ),
    ],
    ids=["en", "fr"],
)
def test_the_readme_gives_the_badges_their_name_in_the_report(
    name: str, line: str, colors: tuple[str, str, str], grey: str
) -> None:
    text = (ROOT / name).read_text(encoding="utf-8")

    for color, relation in zip(colors, ("direct", "indirect", "none"), strict=True):
        assert line.format(color, RELATION_LABELS[relation].partition(":")[0]) in text
    # The grey badge has one text for each reason, and two reasons share the same one.
    texts = dict.fromkeys(
        NOTHING_TO_FIX_LABELS[check]
        for check in ("assessed", "not_applicable", "unassessed", "not_requested")
    )
    assert len(texts) == 3 and grey.format(*texts) in text
