"""Garde-fous sur le contenu réel de la base : sources officielles, couverture, cohérence."""

import re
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
    "mailman.nginx.org",
    "httpd.apache.org",
    "www.php.net",
    "blog.jquery.com",
    "www.drupal.org",
    # Documentation officielle des serveurs et outils cités par les entrées de configuration.
    "git-scm.com",
    "learn.microsoft.com",
    "docs.python.org",
}
# Hôtes larges : seuls ces chemins de documentation sont acceptés.
RESTRICTED_HOST_PATHS = {
    "git-scm.com": "/docs/",
    "learn.microsoft.com": "/en-us/iis/",
    "docs.python.org": "/3/library/",
}
OFFICIAL_GITHUB_PREFIXES = (
    "/php/php-src/security/advisories/",
    "/expressjs/express/security/advisories/",
    "/expressjs/express/releases/",
    "/jquery/jquery/security/advisories/",
)


def entries() -> list[LoadedEntry]:
    result = validate_knowledge_base(ROOT, today=date.today())
    assert result.errors == ()
    return list(result.entries)


ENTRIES = entries()
COMPONENT_RULES = [item.entry for item in ENTRIES if isinstance(item.entry, ComponentEntry)]
CVE_ENTRIES = [item.entry for item in ENTRIES if isinstance(item.entry, CVEEntry)]


def test_component_rules_are_limited_to_advisory_bound_rules() -> None:
    # Les règles de simple support (fin de vie, "latest version") ne sont pas représentables
    # fidèlement avec le schéma actuel : fixed_in y laisserait croire à une version corrigée.
    # Elles sont volontairement absentes (limitation signalée pour PR3).
    assert sorted(rule.component for rule in COMPONENT_RULES) == ["express", "jquery"]


@pytest.mark.parametrize("rule", COMPONENT_RULES, ids=lambda rule: rule.id)
def test_component_rules_name_their_advisories_and_state_their_limits(rule: ComponentEntry) -> None:
    assert "specific security advisories" in rule.summary
    assert "not to a maintenance recommendation" in rule.summary
    assert "does not guarantee the absence of other vulnerabilities" in rule.summary
    assert rule.fixed_in in rule.summary
    assert "CVE-" in rule.summary


def test_component_rules_only_cite_the_cves_that_their_version_fixes() -> None:
    # A CVE named in a summary is presented as fixed by the rule: a flaw that a later version
    # fixes, for example in a dependency, must be told without its number.
    cited = {
        rule.id: sorted(set(re.findall(r"CVE-[0-9-]+", rule.summary))) for rule in COMPONENT_RULES
    }

    assert cited == {
        "express-lt-4-20-0": ["CVE-2024-29041", "CVE-2024-43796"],
        "jquery-lt-3-5-0": ["CVE-2020-11022", "CVE-2020-11023"],
    }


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
            # The page of a list has no "/" at its end.
            assert f"{parts.path}/".startswith(OFFICIAL_GITHUB_PREFIXES), reference
        else:
            assert parts.hostname in OFFICIAL_HOSTS, reference
            if parts.hostname in RESTRICTED_HOST_PATHS:
                assert parts.path.startswith(RESTRICTED_HOST_PATHS[parts.hostname]), reference


@pytest.mark.parametrize("item", ENTRIES, ids=lambda item: item.path)
def test_entries_have_a_review_date_and_a_known_kind(item: LoadedEntry) -> None:
    assert item.entry.kind in {"cve", "component", "config"}
    assert item.entry.last_reviewed >= date(2026, 12, 5)


@pytest.mark.parametrize("rule", COMPONENT_RULES, ids=lambda rule: rule.id)
def test_component_rules_mention_the_backport_caveat_when_they_declare_the_risk(
    rule: ComponentEntry,
) -> None:
    if rule.backport_risk:
        assert "does not prove the state of the fixes" in rule.summary
        assert "does not check the installed fixes" in rule.summary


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


@pytest.mark.parametrize("item", ENTRIES, ids=lambda item: item.path)
def test_severity_is_sourced_or_minimal_and_explicitly_not_a_cvss(item: LoadedEntry) -> None:
    entry = item.entry
    if entry.severity.value == "info":
        assert "is not a CVSS score" in entry.summary
    else:
        assert any(
            label in entry.summary
            for label in ('"Moderate"', '"High"', '"critical"', '"Highly critical')
        )


@pytest.mark.parametrize("entry", CVE_ENTRIES, ids=lambda entry: entry.id)
def test_every_recommended_cve_version_is_stated_in_the_entry_text(entry: CVEEntry) -> None:
    text = " ".join([entry.summary, *entry.steps])
    for fixed in entry.fixed_in:
        assert fixed.version in text, (entry.id, fixed.version)


def test_no_entry_relies_on_a_latest_version_or_support_statement() -> None:
    for item in ENTRIES:
        text = f"{item.entry.summary} {' '.join(item.entry.steps)}".lower()
        assert "latest version" not in text, item.path
        assert "latest release" not in text, item.path
        assert "end of life" not in text or item.entry.kind == "cve", item.path
        assert "end-of-life" not in text or item.entry.kind == "cve", item.path
