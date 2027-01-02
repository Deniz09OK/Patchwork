"""Le moteur sur la vraie base embarquée : chaque entrée est réellement utilisée."""

from datetime import date

import pytest

from patchwork.models import Component, Confidence, CVEFinding, RemediationMatch, Severity
from patchwork.remediation.engine import (
    BACKPORT_CAVEAT,
    SCOPE_CAVEAT,
    VERSION_CAVEAT,
    RemediationEngine,
)
from patchwork.remediation.loader import default_knowledge_root
from patchwork.remediation.schema import ComponentEntry, ConfigEntry, CVEEntry
from patchwork.remediation.validate import validate_knowledge_base

REVIEWED = date(2026, 12, 5)
# Entries whose sources were read again after the first review.
REVIEWED_AGAIN = date(2026, 12, 22)
# The last review of the base: an earlier clock would refuse its entry as a future date.
LOADED_ON = date(2027, 1, 2)
ADVISORIES_READ = date(2026, 12, 28)
REVIEW_DATES = {
    "CVE-2018-7600": REVIEWED_AGAIN,
    "CVE-2020-11022": REVIEWED_AGAIN,
    "CVE-2021-23017": ADVISORIES_READ,
    "CVE-2021-41773": ADVISORIES_READ,
    "CVE-2024-4577": LOADED_ON,
    "jquery-lt-3-5-0": REVIEWED_AGAIN,
}


def real_engine(today: date = LOADED_ON) -> RemediationEngine:
    return RemediationEngine.from_knowledge_base(clock=lambda: today)


def finding(
    cve_id: str,
    name: str,
    version: str | None,
    confidence: Confidence = Confidence.PROBABLE,
) -> CVEFinding:
    return CVEFinding(
        cve_id=cve_id,
        description="",
        component=Component(name, version, (), confidence),
        severity=Severity.HIGH,
        priority=1,
        cvss=None,
        kev=None,
        epss=None,
        confidence=confidence,
    )


CVE_CASES = [
    ("CVE-2021-23017", "nginx", "1.18.0", ("1.20.1", "1.21.0")),
    ("CVE-2021-41773", "apache", "2.4.49", ("2.4.51",)),
    ("CVE-2024-4577", "php", "8.1.20", ("8.1.29", "8.2.20", "8.3.8")),
    ("CVE-2020-11022", "jquery", "3.4.1", ("3.5.0",)),
    ("CVE-2018-7600", "drupal", "8.5.0", ("7.58", "8.3.9", "8.4.6", "8.5.1")),
]


def test_the_real_base_contains_exactly_the_expected_entries() -> None:
    result = validate_knowledge_base(default_knowledge_root(), today=LOADED_ON)
    entries = [item.entry for item in result.entries]

    assert result.errors == ()
    assert len(entries) == 19
    assert sorted(entry.id for entry in entries if isinstance(entry, ConfigEntry)) == [
        "EXP-DIR-LISTING",
        "EXP-GIT-HEAD",
        "EXP-SERVER-STATUS",
    ]
    assert sorted(entry.id for entry in entries if isinstance(entry, CVEEntry)) == sorted(
        case[0] for case in CVE_CASES
    )
    assert sorted(entry.id for entry in entries if isinstance(entry, ComponentEntry)) == [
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


@pytest.mark.parametrize(("cve_id", "name", "version", "fixed"), CVE_CASES)
def test_each_real_cve_entry_is_used(cve_id: str, name: str, version: str, fixed: tuple) -> None:
    result = real_engine().remediate(finding(cve_id, name, version))

    assert result.match is RemediationMatch.CVE
    assert result.entry_id == cve_id
    assert result.fixed_in == fixed
    assert result.references and result.steps and result.title
    assert result.reviewed_on == REVIEW_DATES.get(cve_id, REVIEWED)
    assert SCOPE_CAVEAT in result.caveats and VERSION_CAVEAT in result.caveats
    assert not any("not reviewed" in caveat for caveat in result.caveats)
    assert result.confidence is Confidence.PROBABLE


@pytest.mark.parametrize(("cve_id", "name", "version", "fixed"), CVE_CASES)
def test_real_cve_entries_keep_their_confidence_and_manual_notice(
    cve_id: str, name: str, version: str, fixed: tuple
) -> None:
    result = real_engine().remediate(finding(cve_id, name, version, Confidence.POSSIBLE))

    assert result.confidence is Confidence.POSSIBLE
    assert result.needs_manual_verification


@pytest.mark.parametrize(
    ("name", "version", "rule_id", "fixed", "cited"),
    [
        ("express", "4.19.0", "express-lt-4-20-0", "4.20.0", "CVE-2024-29041"),
        ("express", "4.17.1", "express-lt-4-20-0", "4.20.0", "CVE-2024-43796"),
        ("jquery", "3.4.1", "jquery-lt-3-5-0", "3.5.0", "CVE-2020-11023"),
        ("jquery", "1.0.3", "jquery-lt-3-5-0", "3.5.0", "CVE-2020-11023"),
        ("nginx", "1.18.0", "nginx-stable", "1.30.9", "CVE-2022-41741"),
        ("nginx", "1.30.8", "nginx-stable", "1.30.9", "CVE-2026-137663"),
        ("nginx", "1.31.0", "nginx-mainline", "1.31.11", "CVE-2026-42530"),
        ("nginx", "1.31.5", "nginx-mainline", "1.31.11", "CVE-2026-120993"),
        ("nginx", "1.31.10", "nginx-mainline", "1.31.11", "CVE-2026-141138"),
        ("apache", "2.4.0", "apache-2-4", "2.4.72", "CVE-2012-0883"),
        ("apache", "2.4.49", "apache-2-4", "2.4.72", "CVE-2021-42013"),
        ("apache", "2.4.71", "apache-2-4", "2.4.72", "CVE-2026-137827"),
        ("php", "5.3.3", "php-old-branches", "8.3.38", "CVE-2012-1823"),
        ("php", "8.1.2", "php-old-branches", "8.3.38", "CVE-2026-109618"),
        ("php", "8.2.36", "php-old-branches", "8.3.38", "CVE-2026-9672"),
        ("php", "8.3.0", "php-8-3", "8.3.38", "CVE-2026-109619"),
        ("php", "8.3.37", "php-8-3", "8.3.38", "CVE-2026-9672"),
        ("php", "8.4.28", "php-8-4", "8.4.29", "CVE-2026-6104"),
        ("php", "8.5.3", "php-8-5", "8.5.14", "CVE-2026-109618"),
        ("php", "8.6.0", "php-8-6", "8.6.1", "CVE-2026-150185"),
        ("wordpress", "4.6.30", "wordpress-core", "7.1.5", "CVE-2017-17092"),
        ("wordpress", "4.7.39", "wordpress-core", "7.1.5", "CVE-2026-119977"),
        ("wordpress", "6.4", "wordpress-core", "7.1.5", "CVE-2026-60137"),
        ("wordpress", "6.4.14", "wordpress-core", "7.1.5", "CVE-2026-119977"),
        ("wordpress", "6.5-RC1", "wordpress-core", "7.1.5", "CVE-2026-63030"),
        ("wordpress", "7.1", "wordpress-core", "7.1.5", "CVE-2026-87902"),
        ("wordpress", "7.1.4", "wordpress-core", "7.1.5", "CVE-2026-119977"),
    ],
)
def test_real_component_rules_apply_with_their_scope_warning(
    name: str, version: str, rule_id: str, fixed: str, cited: str
) -> None:
    result = real_engine().remediate(finding(cited, name, version))

    assert result.match is RemediationMatch.COMPONENT
    assert result.entry_id == rule_id
    assert result.fixed_in == (fixed,)
    assert "does not guarantee the absence of other vulnerabilities" in SCOPE_CAVEAT
    assert SCOPE_CAVEAT in result.caveats
    assert "security advisories" in result.summary
    assert result.indirect is False
    assert not any("does not cite" in caveat for caveat in result.caveats)
    # Distributions backport the fixes of jQuery, nginx, Apache, PHP and WordPress; no backport
    # of the two Express fixes was found.
    assert (BACKPORT_CAVEAT in result.caveats) == (name != "express")


def test_a_rule_states_when_it_does_not_cite_the_finding_cve() -> None:
    result = real_engine().remediate(finding("CVE-2099-0001", "jquery", "3.4.1"))

    assert result.match is RemediationMatch.COMPONENT
    notice = next(caveat for caveat in result.caveats if "does not cite" in caveat)
    assert "CVE-2099-0001" in notice
    assert "CVE-2020-11022, CVE-2020-11023" in notice


def test_the_cves_that_the_page_of_nginx_does_not_have_stay_to_be_verified() -> None:
    for cve_id in ("CVE-2023-44487", "CVE-2021-3618"):
        result = real_engine().remediate(finding(cve_id, "nginx", "1.18.0"))

        assert (result.entry_id, result.indirect) == ("nginx-stable", True)
        assert f"does not cite {cve_id}: " in result.caveats[0]
        assert " CVEs) and does not guarantee " in result.caveats[0]


@pytest.mark.parametrize(
    ("cve_id", "name", "version", "rule_id"),
    [
        ("CVE-2020-11022", "jquery", "3.4.1", "jquery-lt-3-5-0"),
        ("CVE-2021-23017", "nginx", "1.18.0", "nginx-stable"),
        ("CVE-2021-41773", "apache", "2.4.49", "apache-2-4"),
        ("CVE-2024-4577", "php", "8.1.20", "php-old-branches"),
        ("CVE-2024-4577", "php", "8.3.7", "php-8-3"),
    ],
)
def test_a_cve_entry_still_wins_over_the_rule_of_its_component(
    cve_id: str, name: str, version: str, rule_id: str
) -> None:
    target = finding(cve_id, name, version)

    result = real_engine().remediate(target)
    for_the_component = real_engine().remediate_component(target.component)

    assert (result.match, result.entry_id) == (RemediationMatch.CVE, cve_id)
    assert for_the_component.entry_id == rule_id
    # An older version than the one of the rule sends the reader to the rule.
    newer = set(for_the_component.fixed_in) - set(result.fixed_in)
    assert any("more recent version" in step for step in result.steps) == bool(newer)


@pytest.mark.parametrize(
    ("name", "version"),
    [
        ("express", "4.20.0"),
        ("express", "5.0.0"),
        ("jquery", "3.5.0"),
        ("jquery", "1.0.2"),
        ("nginx", "1.30.9"),
        ("nginx", "1.31.11"),
        ("nginx", "1.32.0"),
        ("apache", "2.4.72"),
        ("apache", "2.2.34"),
        ("php", "8.2.37"),
        ("php", "8.3.38"),
        ("php", "8.4.29"),
        ("php", "8.5.14"),
        ("php", "8.6.1"),
        ("wordpress", "4.7.40"),
        ("wordpress", "6.4.15"),
        ("wordpress", "6.4.16"),
        ("wordpress", "7.0.9"),
        ("wordpress", "7.1.5"),
        ("wordpress", "7.2"),
        ("wordpress", "7.3-alpha-66174"),
    ],
)
def test_real_rule_bounds_exclude_fixed_and_older_than_covered_versions(
    name: str, version: str
) -> None:
    result = real_engine().remediate_component(Component(name, version, (), Confidence.PROBABLE))

    assert result.match is RemediationMatch.NONE


@pytest.mark.parametrize(
    ("name", "branch", "release"),
    [
        ("jquery", "3", "3.4.1"),
        ("express", "4", "4.17.1"),
        ("nginx", "1.18", "1.18.0"),
        ("apache", "2.4", "2.4.49"),
        ("php", "8.1", "8.1.2"),
        ("wordpress", "6", "6.4.2"),
    ],
)
def test_a_branch_does_not_receive_the_remediation_of_its_old_releases(
    name: str, branch: str, release: str
) -> None:
    def remediate(version: str) -> RemediationMatch:
        target = Component(name, version, (), Confidence.PROBABLE)
        return real_engine().remediate_component(target).match

    assert remediate(release) is RemediationMatch.COMPONENT
    assert remediate(branch) is RemediationMatch.NONE


@pytest.mark.parametrize(
    ("name", "version"),
    [
        ("nginx", "1.30.9"),
        ("apache", "2.2.34"),
        ("php", "8.2.37"),
        ("python", "3.10.12"),
        ("wordpress", "6.4.15"),
        ("drupal", "10.1.2"),
    ],
)
def test_components_without_a_rule_have_an_explicit_missing_remediation(
    name: str, version: str
) -> None:
    for_cve = real_engine().remediate(finding("CVE-2099-0001", name, version))
    for_component = real_engine().remediate_component(
        Component(name, version, (), Confidence.PROBABLE)
    )

    for result in (for_cve, for_component):
        assert result.match is RemediationMatch.NONE
        assert result.summary.startswith("No validated remediation yet")
        assert f"{name} {version}" in result.summary
        assert not result.available


def test_real_entries_are_flagged_when_they_get_old() -> None:
    old = date(2027, 12, 29)  # 366 days after the review of 2026-12-28

    cve = real_engine(old).remediate(finding("CVE-2020-11022", "jquery", "3.4.1"))
    rule = real_engine(old).remediate(finding("CVE-2099-0001", "express", "4.17.1"))

    for result, age, reviewed in (
        (cve, "372 days", "2026-12-22"),
        (rule, "366 days", "2026-12-28"),
    ):
        notice = next(caveat for caveat in result.caveats if "not reviewed" in caveat)
        assert age in notice and reviewed in notice


def test_real_results_are_deterministic() -> None:
    first = real_engine().remediate(finding("CVE-2024-4577", "php", "8.1.20"))
    second = real_engine().remediate(finding("CVE-2024-4577", "php", "8.1.20"))

    assert first == second
