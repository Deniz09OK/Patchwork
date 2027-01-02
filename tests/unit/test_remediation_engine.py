from dataclasses import replace
from datetime import date, timedelta
from itertools import permutations
from pathlib import Path

import pytest

from patchwork.distributions import package_caveat
from patchwork.models import (
    Component,
    Confidence,
    CVEFinding,
    Evidence,
    Remediation,
    RemediationMatch,
    Severity,
)
from patchwork.remediation.engine import (
    BACKPORT_CAVEAT,
    MANUAL_VERIFICATION_CAVEAT,
    MAX_LISTED_CVES,
    SCOPE_CAVEAT,
    VERSION_CAVEAT,
    AmbiguousRulesError,
    KnowledgeBaseError,
    RemediationEngine,
    ranges_overlap,
)
from patchwork.remediation.schema import KnowledgeDocument, VersionRange
from tests.unit.kb_helpers import TODAY, component_entry, config_entry, cve_entry, write_entry

REPOSITORY = Path(__file__).parent.parent.parent


def entry(data: dict):
    return KnowledgeDocument.model_validate(data).root


def component(name: str = "nginx", version: str | None = "1.18.0", **kwargs) -> Component:
    return Component(name, version, (), kwargs.get("confidence", Confidence.PROBABLE))


def finding(
    cve_id: str = "CVE-2026-0001",
    name: str = "nginx",
    version: str | None = "1.18.0",
    confidence: Confidence = Confidence.PROBABLE,
) -> CVEFinding:
    return CVEFinding(
        cve_id=cve_id,
        description="",
        component=component(name, version, confidence=confidence),
        severity=Severity.HIGH,
        priority=100,
        cvss=7.5,
        kev=False,
        epss=None,
        confidence=confidence,
    )


def rule(
    identifier: str,
    name: str = "nginx",
    fixed: str = "2.0",
    **affected: str,
) -> dict:
    return component_entry(
        id=identifier,
        component=name,
        affected=affected,
        fixed_in=fixed,
        cves=["CVE-2026-0001", "CVE-2026-0002"],
        backport_risk=False,
        summary="Règle fictive.",
    )


def engine(*entries: dict, today: date = TODAY) -> RemediationEngine:
    return RemediationEngine([entry(data) for data in entries], clock=lambda: today)


# --- Priorité et repli --------------------------------------------------------------------


def test_exact_cve_entry_wins_over_a_component_rule() -> None:
    cve = cve_entry(fixed_in=[{"component": "nginx", "version": "1.20.1"}])
    covering_rule = rule("nginx-lt-2", version_end_excluding="2.0", fixed="2.0")

    remediation = engine(covering_rule, cve).remediate(finding())

    assert remediation.match is RemediationMatch.CVE
    assert remediation.entry_id == "CVE-2026-0001"
    assert remediation.fixed_in == ("1.20.1",)


def test_component_rule_is_used_when_there_is_no_cve_entry() -> None:
    remediation = engine(rule("nginx-lt-2", version_end_excluding="2.0")).remediate(
        finding(cve_id="CVE-2026-0002")
    )

    assert remediation.match is RemediationMatch.COMPONENT
    assert remediation.entry_id == "nginx-lt-2"
    assert remediation.fixed_in == ("2.0",)
    assert remediation.title and remediation.steps and remediation.references


def test_a_fixed_version_of_an_older_branch_has_no_rule() -> None:
    older = {**rule("nginx-lt-2", version_end_excluding="2.0"), "also_fixed_in": ["1.18.5"]}
    affected, fixed = component(version="1.18.4"), component(version="1.18.5")

    # The report only has fixed_in: an older branch does not always have every fix.
    assert engine(older).remediate_component(affected).fixed_in == ("2.0",)
    assert engine(older).remediate_component(fixed).match is RemediationMatch.NONE
    assert engine(older).remediate(finding(version="1.18.5")).match is RemediationMatch.NONE


def test_cve_lookup_is_exact() -> None:
    cve = cve_entry(id="CVE-2026-0001")

    assert engine(cve).remediate(finding(cve_id="CVE-2026-00010")).match is RemediationMatch.NONE
    assert engine(cve).remediate(finding(cve_id="CVE-2026-0001")).match is RemediationMatch.CVE


def test_a_rule_that_does_not_cite_the_cve_says_so() -> None:
    ranged = rule("nginx-lt-2", version_end_excluding="2.0")

    cited = engine(ranged).remediate(finding(cve_id="CVE-2026-0002"))
    uncited = engine(ranged).remediate(finding(cve_id="CVE-2099-9999"))

    assert not any("does not cite" in caveat for caveat in cited.caveats)
    assert cited.indirect is False
    assert uncited.indirect is True
    message = next(caveat for caveat in uncited.caveats if "does not cite" in caveat)
    assert "CVE-2099-9999" in message
    assert "CVE-2026-0001, CVE-2026-0002" in message


def test_a_cve_that_only_the_texts_of_a_rule_name_is_not_presented_as_fixed() -> None:
    ranged = rule("nginx-lt-2", version_end_excluding="2.0")
    for field in ("title", "summary"):
        ranged[field] = "A later version fixes CVE-2026-0003."
    ranged["steps"] = ["Read the advisory of CVE-2026-0003."]

    result = engine(ranged).remediate(finding(cve_id="CVE-2026-0003"))

    assert result.indirect is True
    message = next(caveat for caveat in result.caveats if "does not cite" in caveat)
    assert "(CVE-2026-0001, CVE-2026-0002)" in message


@pytest.mark.parametrize("count", [1, MAX_LISTED_CVES, MAX_LISTED_CVES + 1, 200])
def test_the_caveat_names_the_cves_of_a_rule_or_gives_their_number(count: int) -> None:
    cves = [f"CVE-2026-{number}" for number in range(1_000, 1_000 + count)]
    ranged = {**rule("nginx-lt-2", version_end_excluding="2.0"), "cves": cves}

    result = engine(ranged).remediate(finding(cve_id="CVE-2099-9999"))

    cited = ", ".join(cves) if count <= 5 else f"{count} CVEs"
    assert result.caveats[0] == (
        "This component rule does not cite CVE-2099-9999: the indicated version fixes the cited "
        f"advisories ({cited}) and does not guarantee that CVE-2099-9999 is fixed."
    )


def test_component_without_cve_uses_rules_only() -> None:
    cve = cve_entry()
    ranged = rule("nginx-lt-2", version_end_excluding="2.0")

    remediation = engine(cve, ranged).remediate_component(component())

    assert remediation.match is RemediationMatch.COMPONENT
    assert remediation.indirect is False
    assert not any("does not cite" in caveat for caveat in remediation.caveats)


@pytest.mark.parametrize("version", ["not a version", "9" * 5000], ids=["text", "digits"])
def test_a_version_that_cannot_be_read_has_no_rule(version: str) -> None:
    result = engine(rule("nginx-rule", version_end_excluding="2.0")).remediate_component(
        component(version=version)
    )

    assert result.match is RemediationMatch.NONE


def test_config_entries_are_ignored() -> None:
    result = engine(config_entry()).remediate(finding(cve_id="HDR-TEST-MISSING"))

    assert result.match is RemediationMatch.NONE


# --- Bornes et absence de correspondance ----------------------------------------------------


@pytest.mark.parametrize(
    ("bounds", "version", "expected"),
    [
        ({"version_end_excluding": "2.0"}, "1.9.9", True),
        ({"version_end_excluding": "2.0"}, "2.0.0", False),
        ({"version_end_excluding": "2.0"}, "2.0.1", False),
        ({"version_end_including": "2.0"}, "2.0.0", True),
        ({"version_end_including": "2.0"}, "2.0.1", False),
        ({"version_start_including": "1.0", "version_end_excluding": "2.0"}, "1.0.0", True),
        ({"version_start_including": "1.0", "version_end_excluding": "2.0"}, "0.9.9", False),
        ({"version_start_excluding": "1.0", "version_end_excluding": "2.0"}, "1.0.0", False),
        ({"version_start_excluding": "1.0", "version_end_excluding": "2.0"}, "1.0.1", True),
        ({"version_end_excluding": "2.0"}, "2.0.0rc1", True),
    ],
)
def test_version_bounds(bounds: dict, version: str, expected: bool) -> None:
    fixed = "3.0"
    result = engine(rule("nginx-rule", fixed=fixed, **bounds)).remediate_component(
        component(version=version)
    )

    assert result.available is expected


@pytest.mark.parametrize(
    "target",
    [
        component(name="apache"),
        component(version=None),
        component(version="1.18.0-custom"),
        component(version="n'importe quoi"),
    ],
)
def test_no_match_for_other_component_missing_or_unparsable_version(target: Component) -> None:
    result = engine(rule("nginx-rule", version_end_excluding="2.0")).remediate_component(target)

    assert result.match is RemediationMatch.NONE


def test_a_partial_version_chooses_no_remediation() -> None:
    base = engine(rule("nginx-rule", version_end_excluding="2.0"))
    branch, unknown = component(version="1.18"), component(version=None)

    assert base.remediate_component(component(version="1.18.0")).available
    for result in (base.remediate_component(branch), base.remediate(finding(version="1.18"))):
        assert result.match is RemediationMatch.NONE and not result.available
        assert "nginx 1.18 (partial version)" in result.summary
    assert "partial" not in base.remediate_component(unknown).summary


# --- Chevauchements --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        ({"version_end_excluding": "2.0"}, {"version_start_including": "2.0"}, False),
        ({"version_end_including": "2.0"}, {"version_start_including": "2.0"}, True),
        ({"version_end_excluding": "2.0"}, {"version_start_excluding": "2.0"}, False),
        ({"version_end_including": "2.0"}, {"version_start_excluding": "2.0"}, False),
        ({"version_end_excluding": "2.0"}, {"version_end_excluding": "3.0"}, True),
        ({"version_start_including": "1.0"}, {"version_start_including": "5.0"}, True),
        (
            {"version_start_including": "1.0", "version_end_excluding": "2.0"},
            {"version_start_including": "1.5", "version_end_excluding": "3.0"},
            True,
        ),
        (
            {"version_start_including": "1.0", "version_end_excluding": "2.0"},
            {"version_start_including": "3.0", "version_end_excluding": "4.0"},
            False,
        ),
        ({"version_end_excluding": "2.0"}, {"version_start_including": "3.0"}, False),
        (
            {"version_start_including": "1.0", "version_end_excluding": "3.0"},
            {"version_start_including": "1.5", "version_end_excluding": "2.0"},
            True,
        ),
    ],
)
def test_ranges_overlap(first: dict, second: dict, expected: bool) -> None:
    assert ranges_overlap(VersionRange(**first), VersionRange(**second)) is expected
    assert ranges_overlap(VersionRange(**second), VersionRange(**first)) is expected


def test_overlapping_rules_are_refused_with_a_clear_error() -> None:
    first = rule("nginx-a", fixed="99.0", version_end_excluding="2.0")
    second = rule(
        "nginx-b", fixed="99.0", version_start_including="1.5", version_end_excluding="3.0"
    )

    with pytest.raises(AmbiguousRulesError) as error:
        engine(first, second)

    assert error.value.component == "nginx"
    assert error.value.rule_ids == ("nginx-a", "nginx-b")
    message = str(error.value)
    assert "Ambiguous" in message
    assert "nginx-a and nginx-b" in message
    assert "disjoint" in message


def test_overlap_error_does_not_depend_on_loading_order() -> None:
    entries = [
        rule("nginx-c", fixed="99.0", version_end_excluding="2.0"),
        rule("nginx-a", fixed="99.0", version_start_including="1.5", version_end_excluding="3.0"),
        rule("nginx-b", fixed="99.0", version_start_including="4.0", version_end_excluding="5.0"),
    ]
    messages = set()
    for ordering in permutations(entries):
        with pytest.raises(AmbiguousRulesError) as error:
            engine(*ordering)
        messages.add(str(error.value))

    assert len(messages) == 1


def test_disjoint_rules_of_the_same_component_are_kept() -> None:
    older = rule(
        "nginx-1-30", fixed="1.30.8", version_start_including="1.0", version_end_excluding="1.30.8"
    )
    newer = rule(
        "nginx-1-31",
        fixed="1.31.10",
        version_start_including="1.31.0",
        version_end_excluding="1.31.10",
    )
    other_component = rule("apache-all", name="apache", fixed="9.0", version_end_excluding="9.0")
    base = engine(older, newer, other_component)

    assert base.remediate_component(component(version="1.18.0")).entry_id == "nginx-1-30"
    assert base.remediate_component(component(version="1.31.4")).entry_id == "nginx-1-31"
    assert base.remediate_component(component(version="1.30.9")).match is RemediationMatch.NONE
    assert base.remediate_component(component("apache", "2.4.1")).entry_id == "apache-all"


def test_results_do_not_depend_on_loading_order() -> None:
    entries = [
        rule(
            "nginx-1-30",
            fixed="1.30.8",
            version_start_including="1.0",
            version_end_excluding="1.30.8",
        ),
        rule(
            "nginx-1-31",
            fixed="1.31.10",
            version_start_including="1.31.0",
            version_end_excluding="1.31.10",
        ),
        cve_entry(id="CVE-2026-0001"),
    ]
    versions = ["0.9", "1.18.0", "1.30.8", "1.31.4", "2.0"]
    outcomes = []
    for ordering in permutations(entries):
        base = engine(*ordering)
        outcomes.append(
            [base.remediate(finding(version=version)) for version in versions]
            + [
                base.remediate(finding(cve_id="CVE-2099-1", version=version))
                for version in versions
            ]
        )

    assert all(outcome == outcomes[0] for outcome in outcomes)


def test_duplicate_cve_entries_are_refused() -> None:
    with pytest.raises(KnowledgeBaseError, match="Duplicate"):
        engine(cve_entry(), cve_entry())


# --- Absence de remédiation ------------------------------------------------------------------


def test_missing_remediation_is_explicit_for_a_cve_and_for_a_component() -> None:
    base = engine(rule("nginx-rule", version_end_excluding="1.0"))

    for_cve = base.remediate(finding(cve_id="CVE-2099-0001", name="php", version="7.4.3"))
    for_component = base.remediate_component(component("php", "7.4.3"))
    without_version = base.remediate_component(component("php", None))

    assert for_cve.available is False
    assert for_cve.summary.startswith("No validated remediation yet")
    assert "CVE-2099-0001 on php 7.4.3" in for_cve.summary
    assert "deduced or invented" in for_cve.summary
    assert for_component.summary.startswith("No validated remediation yet")
    assert "php 7.4.3" in for_component.summary
    assert "CVE" not in for_component.summary
    assert "php." in without_version.summary
    for result in (for_cve, for_component, without_version):
        assert result.match is RemediationMatch.NONE
        assert result.entry_id is None and result.title is None
        assert result.steps == () and result.references == () and result.snippets == ()
        assert result.fixed_in == () and result.reviewed_on is None
        assert result.source == "kb"


# --- Confiance -----------------------------------------------------------------------------


@pytest.mark.parametrize("confidence", list(Confidence))
@pytest.mark.parametrize("kind", ["cve", "component", "none"])
def test_confidence_is_propagated_and_never_raised(confidence: Confidence, kind: str) -> None:
    base = engine(cve_entry(), rule("nginx-rule", version_end_excluding="2.0"))
    target = {
        "cve": finding(confidence=confidence),
        "component": finding(cve_id="CVE-2026-0002", confidence=confidence),
        "none": finding(cve_id="CVE-2026-0002", version="9.9", confidence=confidence),
    }[kind]

    result = base.remediate(target)

    assert result.confidence is confidence


@pytest.mark.parametrize("kind", ["cve", "component", "none"])
def test_a_possible_result_is_to_be_verified_manually(kind: str) -> None:
    base = engine(cve_entry(), rule("nginx-rule", version_end_excluding="2.0"))
    target = {
        "cve": finding(confidence=Confidence.POSSIBLE),
        "component": finding(cve_id="CVE-2026-0002", confidence=Confidence.POSSIBLE),
        "none": finding(cve_id="CVE-2026-0002", version="9.9", confidence=Confidence.POSSIBLE),
    }[kind]

    result = base.remediate(target)

    assert result.needs_manual_verification
    assert result.caveats[0] == MANUAL_VERIFICATION_CAVEAT


@pytest.mark.parametrize(
    "entries",
    [[rule("nginx-lt-2", version_end_excluding="2.0")], []],
    ids=["component rule", "no remediation"],
)
def test_the_caveats_of_a_component_begin_with_its_distribution(entries: list[dict]) -> None:
    evidence = (Evidence("https://lab.example/", "header:server", "nginx/1.18.0 (Ubuntu)"),)
    packaged = replace(component(), evidence=evidence)
    base = engine(*entries)

    before, after = (base.remediate_component(item) for item in (component(), packaged))

    assert after == replace(before, caveats=(package_caveat(packaged), *before.caveats))
    assert "Ubuntu" in after.caveats[0]
    # Said once for the component, and not again for each of its CVEs.
    for_the_cve = base.remediate(replace(finding(), component=packaged))
    assert for_the_cve == base.remediate(finding())


@pytest.mark.parametrize(
    "entries",
    [[cve_entry()], [rule("nginx-lt-2", version_end_excluding="2.0")], []],
    ids=["CVE entry", "component rule", "no remediation"],
)
def test_the_caveats_begin_with_the_reason_to_verify(entries: list[dict]) -> None:
    possible = finding(confidence=Confidence.POSSIBLE)
    to_verify = replace(possible, to_verify=("First reason", "Second reason"))

    before, after = (engine(*entries).remediate(item) for item in (possible, to_verify))

    assert before.caveats[0] == MANUAL_VERIFICATION_CAVEAT
    assert after == replace(before, caveats=("First reason.", "Second reason.", *before.caveats))


def test_a_probable_result_carries_no_manual_verification_notice() -> None:
    result = engine(cve_entry()).remediate(finding())

    assert not result.needs_manual_verification
    assert MANUAL_VERIFICATION_CAVEAT not in result.caveats


# --- Rétroportage, portée, date de relecture ------------------------------------------------


def test_backport_caveat_follows_the_rule_declaration() -> None:
    risky = component_entry(
        id="nginx-risky",
        backport_risk=True,
        affected={"version_end_excluding": "2.0"},
        fixed_in="2.0",
    )
    safe = component_entry(
        id="apache-safe",
        component="apache",
        backport_risk=False,
        affected={"version_end_excluding": "2.0"},
        fixed_in="2.0",
    )
    base = engine(risky, safe)

    assert BACKPORT_CAVEAT in base.remediate_component(component("nginx", "1.0.0")).caveats
    assert BACKPORT_CAVEAT not in base.remediate_component(component("apache", "1.0.0")).caveats
    assert "Patchwork does not check the installed fixes" in VERSION_CAVEAT
    assert "backport" in BACKPORT_CAVEAT


def test_every_remediation_with_a_fixed_version_warns_about_installed_patches() -> None:
    cve = cve_entry(fixed_in=[{"component": "nginx", "version": "1.20.1"}])
    base = engine(cve, rule("nginx-rule", version_end_excluding="2.0"))

    for result in (base.remediate(finding()), base.remediate(finding(cve_id="CVE-2026-0002"))):
        assert result.fixed_in
        assert VERSION_CAVEAT in result.caveats
        assert SCOPE_CAVEAT in result.caveats


def test_cve_entry_lists_only_the_fixed_versions_of_the_detected_component() -> None:
    cve = cve_entry(
        fixed_in=[
            {"component": "nginx", "version": "1.21.0"},
            {"component": "apache", "version": "2.4.51"},
            {"component": "nginx", "version": "1.20.1"},
        ]
    )
    base = engine(cve)

    nginx = base.remediate(finding(name="nginx"))
    jquery = base.remediate(finding(name="jquery", version="3.0"))

    assert nginx.fixed_in == ("1.20.1", "1.21.0")
    assert jquery.fixed_in == ()
    assert "does not state a fixed version for the component jquery" in jquery.caveats[0]
    assert VERSION_CAVEAT not in jquery.caveats


def test_review_date_is_exposed_and_old_entries_are_flagged() -> None:
    data = cve_entry(last_reviewed=TODAY - timedelta(days=365))
    stale = cve_entry(id="CVE-2026-0002", last_reviewed=TODAY - timedelta(days=366))
    base = engine(data, stale)

    fresh_result = base.remediate(finding(cve_id="CVE-2026-0001"))
    stale_result = base.remediate(finding(cve_id="CVE-2026-0002"))

    assert fresh_result.reviewed_on == TODAY - timedelta(days=365)
    assert not any("not reviewed" in caveat for caveat in fresh_result.caveats)
    notice = next(caveat for caveat in stale_result.caveats if "not reviewed" in caveat)
    assert "366 days" in notice
    assert (TODAY - timedelta(days=366)).isoformat() in notice


def test_staleness_follows_the_injected_clock() -> None:
    data = cve_entry(last_reviewed=date(2026, 12, 1))

    later = engine(data, today=date(2028, 1, 1)).remediate(finding())
    sooner = engine(data, today=date(2026, 12, 5)).remediate(finding())

    assert any("not reviewed" in caveat for caveat in later.caveats)
    assert not any("not reviewed" in caveat for caveat in sooner.caveats)


def test_result_is_deterministic_and_immutable() -> None:
    base = engine(cve_entry(), rule("nginx-rule", version_end_excluding="2.0"))

    first = base.remediate(finding(cve_id="CVE-2026-0002"))
    second = base.remediate(finding(cve_id="CVE-2026-0002"))

    assert first == second
    assert isinstance(first, Remediation)
    with pytest.raises(AttributeError):
        first.summary = "autre"  # type: ignore[misc]


def test_snippets_are_carried_over() -> None:
    data = cve_entry(snippets=[{"platform": "nginx", "code": "return 403;\n"}])

    snippets = engine(data).remediate(finding()).snippets

    assert [(item.platform, item.code) for item in snippets] == [("nginx", "return 403;\n")]


# --- Chargement de la base -----------------------------------------------------------------


def test_engine_loads_the_packaged_or_repository_base_by_default() -> None:
    base = RemediationEngine.from_knowledge_base(clock=lambda: date(2027, 1, 2))

    assert base.remediate(finding(cve_id="CVE-2021-23017")).match is RemediationMatch.CVE


def test_invalid_base_is_refused_with_its_errors(tmp_path: Path) -> None:
    write_entry(tmp_path, "cves", cve_entry(references=["http://example.com"]))

    with pytest.raises(KnowledgeBaseError) as error:
        RemediationEngine.from_knowledge_base(tmp_path, clock=lambda: TODAY)

    assert "Invalid" in str(error.value)
    assert error.value.issues
    assert error.value.issues[0].path == "cves/cve-2026-0001.yaml"


def test_missing_base_directory_is_refused(tmp_path: Path) -> None:
    with pytest.raises(KnowledgeBaseError, match="directory not found"):
        RemediationEngine.from_knowledge_base(tmp_path / "absent", clock=lambda: TODAY)


def test_valid_custom_base_is_loaded(tmp_path: Path) -> None:
    write_entry(tmp_path, "cves", cve_entry())

    base = RemediationEngine.from_knowledge_base(tmp_path, clock=lambda: TODAY)

    assert base.remediate(finding()).entry_id == "CVE-2026-0001"
