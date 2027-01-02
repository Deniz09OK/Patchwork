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
    "wordpress.org",
    "developer.wordpress.org",
    # Documentation officielle des serveurs et outils cités par les entrées de configuration.
    "git-scm.com",
    "learn.microsoft.com",
    "docs.python.org",
}
# Hôtes larges : seuls ces chemins de documentation sont acceptés.
RESTRICTED_HOST_PATHS: dict[str, str | tuple[str, ...]] = {
    "wordpress.org": ("/download/releases/", "/about/requirements/"),
    "developer.wordpress.org": "/advanced-administration/",
    "git-scm.com": "/docs/",
    "learn.microsoft.com": "/en-us/iis/",
    "docs.python.org": "/3/library/",
}
OFFICIAL_GITHUB_PREFIXES = (
    "/php/php-src/security/advisories/",
    "/expressjs/express/security/advisories/",
    "/expressjs/express/releases/",
    "/jquery/jquery/security/advisories/",
    "/WordPress/wordpress-develop/security/advisories/",
)
# The NVD is a source for this rule only: the advisories of WordPress rarely have a CVE number.
NVD_RULE = "wordpress-core"
NVD_PAGE = "https://nvd.nist.gov/vuln/detail/"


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
    assert sorted(rule.id for rule in COMPONENT_RULES) == [
        "apache-2-4",
        "express-lt-4-20-0",
        "jquery-lt-3-5-0",
        "nginx-mainline",
        "nginx-stable",
        "php-8-3",
        "php-8-4",
        "php-8-5",
        "php-8-6",
        "php-old-branches",
        "wordpress-core",
    ]


@pytest.mark.parametrize("rule", COMPONENT_RULES, ids=lambda rule: rule.id)
def test_component_rules_tell_their_source_and_their_fixed_version(rule: ComponentEntry) -> None:
    # The engine adds the limits (other vulnerabilities, fixes of a distribution) to every rule.
    assert "security advisories" in rule.summary
    assert rule.fixed_in in rule.summary
    assert rule.fixed_in in rule.title


def test_component_rules_only_list_the_cves_that_their_version_fixes() -> None:
    # A CVE of this list is presented as fixed by the rule.
    cves = {rule.id: set(rule.cves) for rule in COMPONENT_RULES}

    assert cves["express-lt-4-20-0"] == {"CVE-2024-29041", "CVE-2024-43796"}
    assert cves["jquery-lt-3-5-0"] == {"CVE-2020-11022", "CVE-2020-11023"}
    # The page of nginx says that no version fixes this one.
    assert "CVE-2009-4487" not in cves["nginx-stable"] | cves["nginx-mainline"]
    # These two only affect some versions of the 1.31 branch.
    only_mainline = {"CVE-2026-42530", "CVE-2026-120993"}
    assert only_mainline <= cves["nginx-mainline"] - cves["nginx-stable"]
    # The page of Apache only names these two in the text of another advisory.
    assert not {"CVE-2008-0455", "CVE-2023-44487"} & cves["apache-2-4"]


# The components whose rules follow pages that often change.
FOLLOWED = {"nginx", "apache", "php", "wordpress"}


def test_the_rule_of_wordpress_has_the_cves_that_its_version_fixes() -> None:
    (rule,) = (rule for rule in COMPONENT_RULES if rule.component == "wordpress")
    cves = set(rule.cves)

    # Already exploited. The advisories of WordPress do not have the number of the last one.
    assert {"CVE-2026-60137", "CVE-2026-63030", "CVE-2026-87902", "CVE-2026-119977"} <= cves
    assert {"CVE-2026-64638", "CVE-2026-65640"} <= cves  # only in the advisories
    assert {"CVE-2023-2745", "CVE-2023-39999"} <= cves  # several ranges in the NVD
    # No version fixes these two, according to the NVD.
    assert not {"CVE-2022-3590", "CVE-2007-2627"} & cves


def test_the_branches_of_the_texts_of_wordpress_come_from_its_rule() -> None:
    (rule,) = (rule for rule in COMPONENT_RULES if rule.component == "wordpress")
    first = ".".join(rule.also_fixed_in[0].split(".")[:2])
    written = re.findall(
        r"(?<![0-9.])[0-9]+\.[0-9]+(?!\.?[0-9])", " ".join([rule.title, rule.summary, *rule.steps])
    )

    assert written == [first, first]


def test_only_wordpress_has_fixed_versions_in_its_older_branches() -> None:
    assert [rule.id for rule in COMPONENT_RULES if rule.also_fixed_in] == ["wordpress-core"]


def test_the_rules_of_php_have_the_cves_that_each_branch_fixes() -> None:
    cves = {rule.id: set(rule.cves) for rule in COMPONENT_RULES if rule.component == "php"}
    old, rules = cves["php-old-branches"], cves.values()

    # Already exploited, and only in the advisories: the changelogs do not name them.
    exploited = {"CVE-2026-109618", "CVE-2026-109619"}
    assert [name for name in cves if exploited <= cves[name]] == [
        "php-8-3",
        "php-8-4",
        "php-8-5",
        "php-old-branches",
    ]
    assert "CVE-2012-1823" in old - cves["php-8-3"]
    # Only the 8.4 and 8.5 branches have a fix for these three.
    without_fix = {"CVE-2026-6104", "CVE-2026-7263", "CVE-2026-17544"}
    assert without_fix <= cves["php-8-4"] & cves["php-8-5"]
    assert not without_fix & (cves["php-8-3"] | old)
    # No version fixes the first one. The changelogs only cite the other ones.
    absent = {"CVE-2024-2408", "CVE-2006-7243", "CVE-2007-1887", "CVE-2007-4783", "CVE-2007-4840"}
    assert not any((absent | {"CVE-2015-0235"}) & rule for rule in rules)


@pytest.mark.parametrize(
    "rule",
    [rule for rule in COMPONENT_RULES if rule.component in FOLLOWED],
    ids=lambda rule: rule.id,
)
def test_the_versions_of_the_texts_come_from_the_rules_of_the_component(
    rule: ComponentEntry,
) -> None:
    """These rules often change: a version forgotten in a text would be an old one."""
    known = set()
    for item in COMPONENT_RULES:
        if item.component == rule.component:
            end = item.affected.version_end_excluding
            assert end is not None
            *branch, number = end.split(".")
            last = ".".join([*branch, str(int(number) - 1)])
            known |= {item.fixed_in, item.affected.version_start_including, end, last}
    written = re.findall(
        r"[0-9]+(?:\.[0-9]+){2,}", " ".join([rule.title, rule.summary, *rule.steps])
    )

    assert written and set(written) <= known


def test_a_cve_with_its_own_entry_is_also_in_a_rule_of_its_component() -> None:
    # The entry can send the reader to this rule, whose version is more recent.
    for entry in CVE_ENTRIES:
        component = entry.fixed_in[0].component
        rules = [rule for rule in COMPONENT_RULES if rule.component == component]
        assert not rules or any(entry.id in rule.cves for rule in rules), entry.id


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
        if item.entry.id == NVD_RULE and reference.startswith(NVD_PAGE):
            assert reference.removeprefix(NVD_PAGE) in item.entry.cves, reference
        elif parts.hostname == "github.com":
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
