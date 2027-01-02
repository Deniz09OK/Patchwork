import pytest
from pydantic import ValidationError

from patchwork.models import Severity
from patchwork.remediation.schema import (
    ComponentEntry,
    ConfigEntry,
    CVEEntry,
    KnowledgeDocument,
    VersionRange,
)
from tests.unit.kb_helpers import component_entry, config_entry, cve_entry, without


def parse(entry: dict):
    return KnowledgeDocument.model_validate(entry).root


def test_each_kind_is_parsed_into_its_own_model() -> None:
    assert isinstance(parse(cve_entry()), CVEEntry)
    assert isinstance(parse(config_entry()), ConfigEntry)
    assert isinstance(parse(component_entry()), ComponentEntry)


def test_valid_entry_keeps_all_fields() -> None:
    entry = parse(
        cve_entry(
            cwe=["CWE-79"],
            owasp="A03:2021",
            snippets=[{"platform": "nginx", "code": 'add_header X "1";\n'}],
            fixed_in=[{"component": "nginx", "version": "1.20.1"}],
        )
    )

    assert entry.severity is Severity.HIGH
    assert entry.cwe == ["CWE-79"]
    assert entry.owasp == "A03:2021"
    assert entry.snippets[0].platform == "nginx"
    assert entry.fixed_in[0].version == "1.20.1"


def test_entries_are_immutable() -> None:
    entry = parse(cve_entry())

    with pytest.raises(ValidationError):
        entry.title = "autre"  # type: ignore[misc]


INVALID_ENTRIES = {
    "unknown field": cve_entry(typo="x"),
    "missing kind": without(cve_entry(), "kind"),
    "unknown kind": cve_entry(kind="cwe"),
    "missing id": without(cve_entry(), "id"),
    "missing references": without(cve_entry(), "references"),
    "empty references": cve_entry(references=[]),
    "missing last_reviewed": without(cve_entry(), "last_reviewed"),
    "last_reviewed not a date": cve_entry(last_reviewed="hier"),
    "bad severity": cve_entry(severity="catastrophique"),
    "empty steps": cve_entry(steps=[]),
    "blank step": cve_entry(steps=["   "]),
    "step with control character": cve_entry(steps=["ok\x1b[31mrouge"]),
    "step with newline": cve_entry(steps=["deux\nlignes"]),
    "too many steps": cve_entry(steps=[f"étape {number}" for number in range(21)]),
    "step too long": cve_entry(steps=["x" * 501]),
    "title with NUL": cve_entry(title="titre\x00"),
    "title too long": cve_entry(title="t" * 201),
    "blank summary": cve_entry(summary="  "),
    "summary too long": cve_entry(summary="s" * 2_001),
    "http reference": cve_entry(references=["http://example.com/a"]),
    "javascript reference": cve_entry(references=["javascript:alert(1)"]),
    "reference without host": cve_entry(references=["https:///chemin"]),
    "reference with credentials": cve_entry(references=["https://user:pw@example.com/a"]),
    "reference with space": cve_entry(references=["https://example.com/a b"]),
    "duplicate references": cve_entry(references=["https://example.com/a"] * 2),
    "too many references": cve_entry(references=[f"https://example.com/{n}" for n in range(11)]),
    "bad CVE id": cve_entry(id="CVE-26-1"),
    "lowercase CVE id": cve_entry(id="cve-2026-0001"),
    "config id starting with CVE": config_entry(id="CVE-TEST-MISSING"),
    "config id lowercase": config_entry(id="hdr-test"),
    "bad CWE": cve_entry(cwe=["79"]),
    "bad OWASP": cve_entry(owasp="Injection"),
    "snippet with bad platform": cve_entry(snippets=[{"platform": "Nginx!", "code": "x"}]),
    "snippet without code": cve_entry(snippets=[{"platform": "nginx"}]),
    "blank snippet": cve_entry(snippets=[{"platform": "nginx", "code": "  "}]),
    "snippet too long": cve_entry(snippets=[{"platform": "nginx", "code": "x" * 4_001}]),
    "snippet with escape": cve_entry(snippets=[{"platform": "nginx", "code": "a\x1bb"}]),
    "too many snippets": cve_entry(snippets=[{"platform": "nginx", "code": "x"}] * 11),
    "fixed_in with bad version": cve_entry(fixed_in=[{"component": "nginx", "version": "bientôt"}]),
    "fixed_in with bad component": cve_entry(fixed_in=[{"component": "Nginx", "version": "1.0"}]),
    "component id without component prefix": component_entry(id="apache-lt-1-20-1"),
    "component without backport_risk": without(component_entry(), "backport_risk"),
    "backport_risk not a boolean": component_entry(backport_risk="peut-être"),
    "component fixed_in inside range": component_entry(fixed_in="1.19.0"),
    "component fixed_in not a version": component_entry(fixed_in="latest"),
    "component without affected": without(component_entry(), "affected"),
    "component without cves": without(component_entry(), "cves"),
    "component with an empty list of cves": component_entry(cves=[]),
    "component with a bad CVE number": component_entry(cves=["CVE-26-1"]),
    "component with a CVE twice": component_entry(cves=["CVE-2026-0001"] * 2),
    "component with unsorted cves": component_entry(cves=["CVE-2026-0002", "CVE-2026-0001"]),
    "cves outside a component rule": cve_entry(cves=["CVE-2026-0001"]),
    "also_fixed_in outside a component rule": cve_entry(also_fixed_in=["1.19.5"]),
    "also_fixed_in with a number": component_entry(also_fixed_in=[1.19]),
    "range without bound": component_entry(affected={}),
    "range with two starts": component_entry(
        affected={"version_start_including": "1.0", "version_start_excluding": "1.1"}
    ),
    "range with two ends": component_entry(
        affected={"version_end_including": "1.0", "version_end_excluding": "1.1"}
    ),
    "range start after end": component_entry(
        affected={"version_start_including": "2.0", "version_end_excluding": "1.0"}
    ),
    "range with invalid version": component_entry(affected={"version_end_excluding": "x.y"}),
    "range with unknown bound": component_entry(affected={"upto": "1.0"}),
}


@pytest.mark.parametrize("entry", INVALID_ENTRIES.values(), ids=INVALID_ENTRIES.keys())
def test_invalid_entries_are_rejected(entry: dict) -> None:
    with pytest.raises(ValidationError):
        parse(entry)


def test_valid_edge_cases_are_accepted() -> None:
    parse(cve_entry(steps=[f"étape {number}" for number in range(20)]))
    parse(cve_entry(summary="ligne 1\nligne 2\twith tab"))
    parse(cve_entry(title="t" * 200))
    parse(config_entry(id="TLS-WEAK-PROTOCOL"))
    parse(component_entry(cves=["CVE-2025-9999", "CVE-2026-0001", "CVE-2026-10000"]))
    parse(
        component_entry(
            affected={"version_start_including": "1.0.0", "version_end_including": "1.0.0"},
            fixed_in="1.0.1",
        )
    )


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("1.17.9", True),  # a branch without fixes
        ("1.18", True),
        ("1.18.4", True),
        ("1.18.5-RC1", True),
        ("1.18.5", False),
        ("1.18.10", False),
        ("1.18.5.1", False),
        ("1.19.5", True),  # the fix of another branch does not count
        ("1.19.6", False),
        ("1.20.0", True),
        ("1.20.1", False),
    ],
)
def test_the_fixed_versions_of_the_older_branches_are_not_affected(
    version: str, expected: bool
) -> None:
    rule = parse(component_entry(also_fixed_in=["1.18.5", "1.19.6"]))

    assert rule.affects(version) is expected
    assert rule.affected.contains(version) is (version != "1.20.1")


def test_a_rule_without_also_fixed_in_only_has_its_range() -> None:
    rule = parse(component_entry())

    assert rule.also_fixed_in == [] and rule.affects("1.18.5") and not rule.affects("1.20.1")


@pytest.mark.parametrize(
    ("bounds", "version", "expected"),
    [
        ({"version_end_excluding": "1.20.1"}, "1.20.0", True),
        ({"version_end_excluding": "1.20.1"}, "1.20.1", False),
        ({"version_end_including": "1.20.1"}, "1.20.1", True),
        ({"version_end_including": "1.20.1"}, "1.20.2", False),
        ({"version_start_including": "1.1.3"}, "1.1.3", True),
        ({"version_start_including": "1.1.3"}, "1.1.2", False),
        ({"version_start_excluding": "1.1.3"}, "1.1.3", False),
        ({"version_start_excluding": "1.1.3"}, "1.1.4", True),
        (
            {"version_start_including": "1.1.3", "version_end_including": "1.22.0"},
            "1.18.0",
            True,
        ),
        ({"version_end_excluding": "1.20.0"}, "1.20.0rc1", True),
    ],
)
def test_version_range_boundaries(bounds: dict, version: str, expected: bool) -> None:
    assert VersionRange(**bounds).contains(version) is expected
