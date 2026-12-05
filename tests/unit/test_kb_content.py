"""Garde-fous sur le contenu réel de la base : sources officielles, couverture, cohérence."""

from datetime import date
from itertools import combinations
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from packaging.version import Version

from patchwork.cve.correlate import mapped_components
from patchwork.remediation.schema import ComponentEntry, CVEEntry, VersionRange
from patchwork.remediation.validate import LoadedEntry, validate_knowledge_base

ROOT = Path(__file__).parent.parent.parent / "knowledge"

# Seules ces sources sont acceptées : avis éditeur, bulletin du projet, documentation officielle.
OFFICIAL_HOSTS = {
    "nginx.org",
    "httpd.apache.org",
    "www.php.net",
    "devguide.python.org",
    "expressjs.com",
    "blog.jquery.com",
    "wordpress.org",
    "www.drupal.org",
}
OFFICIAL_GITHUB_PREFIXES = (
    "/php/php-src/security/advisories/",
    "/expressjs/express/security/advisories/",
    "/jquery/jquery/security/advisories/",
)


def entries() -> list[LoadedEntry]:
    result = validate_knowledge_base(ROOT, today=date.today())
    assert result.errors == ()
    return list(result.entries)


ENTRIES = entries()
COMPONENT_RULES = [item.entry for item in ENTRIES if isinstance(item.entry, ComponentEntry)]
CVE_ENTRIES = [item.entry for item in ENTRIES if isinstance(item.entry, CVEEntry)]


def test_every_correlated_component_has_at_least_one_rule() -> None:
    covered = {rule.component for rule in COMPONENT_RULES}

    assert covered == mapped_components()


def test_initial_cve_entries_are_the_reviewed_ones() -> None:
    assert sorted(entry.id for entry in CVE_ENTRIES) == [
        "CVE-2018-7600",
        "CVE-2020-11022",
        "CVE-2021-23017",
        "CVE-2021-41773",
        "CVE-2024-4577",
    ]


@pytest.mark.parametrize("item", ENTRIES, ids=lambda item: item.path)
def test_references_are_official_sources(item: LoadedEntry) -> None:
    for reference in item.entry.references:
        parts = urlsplit(reference)
        if parts.hostname == "github.com":
            assert parts.path.startswith(OFFICIAL_GITHUB_PREFIXES), reference
        else:
            assert parts.hostname in OFFICIAL_HOSTS, reference


@pytest.mark.parametrize("item", ENTRIES, ids=lambda item: item.path)
def test_entries_have_a_review_date_and_no_config_kind_yet(item: LoadedEntry) -> None:
    assert item.entry.kind in {"cve", "component"}
    assert item.entry.last_reviewed >= date(2026, 12, 5)


@pytest.mark.parametrize("rule", COMPONENT_RULES, ids=lambda rule: rule.id)
def test_component_rules_mention_the_backport_caveat_when_they_declare_the_risk(
    rule: ComponentEntry,
) -> None:
    if rule.backport_risk:
        assert "ne prouve pas l'état des correctifs" in rule.summary
        assert "ne vérifie pas les correctifs installés" in rule.summary


def _overlap(first: VersionRange, second: VersionRange) -> bool:
    bounds = {
        bound
        for version_range in (first, second)
        for bound in (
            version_range.version_start_including,
            version_range.version_start_excluding,
            version_range.version_end_including,
            version_range.version_end_excluding,
        )
        if bound is not None
    }
    return any(
        first.contains(bound) and second.contains(bound) for bound in sorted(bounds, key=Version)
    )


def test_rules_of_a_same_component_never_overlap() -> None:
    # Garde-fou de contenu tant que le moteur (PR3) n'impose pas son propre comportement.
    for first, second in combinations(COMPONENT_RULES, 2):
        if first.component == second.component:
            assert not _overlap(first.affected, second.affected), (first.id, second.id)


def test_overlap_helper_detects_an_overlap() -> None:
    assert _overlap(
        VersionRange(version_end_excluding="2.0"),
        VersionRange(version_start_including="1.5", version_end_excluding="3.0"),
    )
    assert not _overlap(
        VersionRange(version_end_excluding="2.0"),
        VersionRange(version_start_including="2.0", version_end_excluding="3.0"),
    )


@pytest.mark.parametrize("entry", CVE_ENTRIES, ids=lambda entry: entry.id)
def test_cve_entries_name_a_fixed_version_for_a_known_component(entry: CVEEntry) -> None:
    assert entry.fixed_in
    assert {fixed.component for fixed in entry.fixed_in} <= mapped_components()
