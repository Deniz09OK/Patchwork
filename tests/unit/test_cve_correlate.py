import json
from pathlib import Path

import pytest
from packaging.version import Version

from patchwork.cve.correlate import (
    _CPE_NAMES,
    component_cpe,
    correlate,
    finding_confidence,
    is_partial,
    vulnerability_matches,
)
from patchwork.cve.nvd import _parse_cve
from patchwork.cve.service import CVEService
from patchwork.models import (
    CVE,
    Component,
    Confidence,
    ConfigurationNode,
    CPEMatch,
    Severity,
)

FIXTURES = Path(__file__).parent.parent / "fixtures"
NGINX_WILDCARD = "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"


def component(version: str | None = "1.18.0", name: str = "nginx") -> Component:
    return Component(name=name, version=version, evidence=(), confidence=Confidence.PROBABLE)


def cve(cve_id: str = "CVE-2026-0001", **match_values) -> CVE:
    criteria = match_values.pop("criteria", NGINX_WILDCARD)
    return CVE(
        id=cve_id,
        description="Fixture synthétique",
        cvss=match_values.pop("cvss", 9.8),
        configurations=(
            ConfigurationNode(
                "OR",
                False,
                (CPEMatch(criteria=criteria, vulnerable=True, **match_values),),
            ),
        ),
    )


@pytest.mark.parametrize(
    ("version", "match", "expected"),
    [
        ("1.18.0", {}, True),
        ("1.18.0", {"version_end_excluding": "1.18.0"}, False),
        ("1.18.0", {"version_end_excluding": "1.18.1"}, True),
        ("1.18.0", {"version_end_including": "1.18.0"}, True),
        ("1.18.0", {"version_end_including": "1.17.9"}, False),
        ("1.18.0", {"version_start_including": "1.18.0"}, True),
        ("1.18.0", {"version_start_including": "1.18.1"}, False),
        ("1.18.0", {"version_start_excluding": "1.18.0"}, False),
        ("1.18.0", {"version_start_excluding": "1.17.9"}, True),
        ("1.18.0rc1", {"version_end_excluding": "1.18.0"}, True),
        ("1.18.0", {"version_end_excluding": "invalid"}, False),
        ("1.18.0-custom", {}, False),
    ],
)
def test_version_ranges(version: str, match: dict, expected: bool) -> None:
    assert vulnerability_matches(component(version), cve(**match)) is expected


# The shortest version that is complete, and what is still a branch.
COMPLETE = {
    "apache": ("2.4.49", ["2", "2.4"]),
    "nginx": ("1.18.0", ["1", "1.18"]),
    "php": ("7.4.3", ["7", "7.4"]),
    "python": ("3.13.0", ["3", "3.13"]),
    "express": ("4.17.1", ["4", "4.17"]),
    "drupal": ("8.5.0", ["8", "8.5", "10", "10.2", "70.1"]),
    "wordpress": ("5.4", ["5"]),
    "jquery": ("1.7", ["1", "3"]),
}


@pytest.mark.parametrize("name", COMPLETE)
def test_a_branch_is_not_the_version_of_a_release(name: str) -> None:
    complete, branches = COMPLETE[name]

    assert set(COMPLETE) == set(_CPE_NAMES)
    assert not is_partial(name, None)
    assert not is_partial(name, complete) and not is_partial(name, f"{complete}.1")
    assert all(is_partial(name, branch) for branch in branches)


def test_a_release_of_drupal_7_has_two_numbers() -> None:
    assert is_partial("drupal", "7")
    assert not is_partial("drupal", "7.57") and not is_partial("drupal", "6.38")


@pytest.mark.parametrize(("name", "version"), [("bootstrap", "4"), ("iis", "10.0"), ("php", None)])
def test_a_version_that_is_not_compared_is_never_partial(name: str, version: str | None) -> None:
    assert not is_partial(name, version)


def test_a_partial_version_has_no_cve() -> None:
    assert vulnerability_matches(component("1.18.0"), cve())
    assert not vulnerability_matches(component("1.18"), cve())
    assert correlate(component("1.18"), (cve(),), kev=frozenset(), epss={}) == ()


def test_exact_cpe_version_must_match() -> None:
    exact = "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"

    assert vulnerability_matches(component("1.18.0"), cve(criteria=exact))
    assert not vulnerability_matches(component("1.18.1"), cve(criteria=exact))


def test_unknown_version_product_and_non_vulnerable_matches_are_rejected() -> None:
    assert not vulnerability_matches(component(None), cve())
    assert not vulnerability_matches(component(name="unknown"), cve())
    non_vulnerable = CVE(
        id="CVE-2026-0001",
        description="",
        cvss=None,
        configurations=(
            ConfigurationNode("OR", False, (CPEMatch(criteria=NGINX_WILDCARD, vulnerable=False),)),
        ),
    )
    assert not vulnerability_matches(component(), non_vulnerable)
    assert not vulnerability_matches(component(), cve(criteria="invalid"))


def test_correlation_enriches_sorts_and_prioritizes_kev() -> None:
    ordinary = cve("CVE-2026-0002", cvss=9.8)
    exploited = cve("CVE-2026-0001", cvss=5.0)

    findings = correlate(
        component(),
        (ordinary, exploited),
        kev=frozenset({"CVE-2026-0001"}),
        epss={"CVE-2026-0001": 0.75, "CVE-2026-0002": 0.1},
    )

    assert [finding.cve_id for finding in findings] == ["CVE-2026-0001", "CVE-2026-0002"]
    assert findings[0].kev is True
    assert findings[0].epss == 0.75
    assert findings[0].priority == 10_800
    assert findings[0].severity == Severity.MEDIUM
    assert findings[1].severity == Severity.CRITICAL
    assert findings[0].confidence == Confidence.PROBABLE


@pytest.mark.parametrize(
    ("cvss", "severity"),
    [
        (None, Severity.INFO),
        (0, Severity.INFO),
        (3.9, Severity.LOW),
        (4.0, Severity.MEDIUM),
        (7.0, Severity.HIGH),
        (9.0, Severity.CRITICAL),
    ],
)
def test_cvss_severity(cvss: float | None, severity: Severity) -> None:
    finding = correlate(component(), (cve(cvss=cvss),), kev=frozenset(), epss={})[0]

    assert finding.severity == severity


def test_cpe_mapping_and_version_override() -> None:
    assert component_cpe(component()) == NGINX_WILDCARD
    assert component_cpe(component(), version="1.18.0").split(":")[5] == "1.18.0"
    assert component_cpe(component(name="unknown")) is None


@pytest.mark.asyncio
async def test_service_skips_unknown_versions_and_enriches_known_components() -> None:
    class FakeNVD:
        source = "nvd"
        stale_since = None

        async def vulnerabilities(self, cpe_name: str):
            assert cpe_name.split(":")[5] == "1.18.0"
            return (cve(),)

    class FakeKEV:
        source = "kev"
        stale_since = None

        async def known_exploited(self):
            return frozenset()

    class FakeEPSS:
        source = "epss"
        stale_since = None

        async def scores(self, cve_ids: frozenset[str]):
            return {cve_id: 0.2 for cve_id in cve_ids}

    service = CVEService(FakeNVD(), FakeKEV(), FakeEPSS())

    assessment = await service.assess([component(), component(None), component(name="unknown")])

    assert len(assessment.findings) == 1
    assert assessment.findings[0].epss == 0.2
    assert assessment.findings[0].kev is False
    assert assessment.complete
    assert assessment.stale_sources == {}


def test_packaging_handles_prerelease_ordering() -> None:
    assert Version("1.18.0rc1") < Version("1.18.0")


# --- Cas synthétiques reproduits pendant la revue (faux positifs) -----------------------------


def nvd_cve(*configurations: dict) -> CVE:
    parsed = _parse_cve({"cve": {"id": "CVE-2026-0100", "configurations": list(configurations)}})
    assert parsed is not None
    return parsed


def cpe_match(criteria: str = NGINX_WILDCARD, *, vulnerable: bool = True, **bounds: str) -> dict:
    return {"vulnerable": vulnerable, "criteria": criteria, **bounds}


def test_version_dash_means_not_applicable_not_every_version() -> None:
    not_applicable = "cpe:2.3:a:f5:nginx:-:*:*:*:*:*:*:*"

    assert not vulnerability_matches(component("1.18.0"), cve(criteria=not_applicable))


def test_and_configuration_requires_every_part_and_never_matches_unverifiable_platforms() -> None:
    affected = nvd_cve(
        {
            "operator": "AND",
            "nodes": [
                {"operator": "OR", "cpeMatch": [cpe_match(versionEndExcluding="1.20.0")]},
                {
                    "operator": "OR",
                    "cpeMatch": [
                        cpe_match("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", vulnerable=False)
                    ],
                },
            ],
        }
    )

    # Reproduction de la revue : la CVE ne vaut que sous un OS précis, impossible à vérifier.
    assert not vulnerability_matches(component("1.18.0"), affected)


def test_and_configuration_matches_when_every_part_concerns_the_detected_component() -> None:
    affected = nvd_cve(
        {
            "operator": "AND",
            "nodes": [
                {"operator": "OR", "cpeMatch": [cpe_match(versionStartIncluding="1.18.0")]},
                {"operator": "OR", "cpeMatch": [cpe_match(versionEndExcluding="1.20.0")]},
            ],
        }
    )

    assert vulnerability_matches(component("1.18.0"), affected)
    assert not vulnerability_matches(component("1.20.0"), affected)
    assert not vulnerability_matches(component("1.17.0"), affected)


def test_and_configuration_is_rejected_as_soon_as_one_part_does_not_match() -> None:
    affected = nvd_cve(
        {
            "operator": "AND",
            "nodes": [
                {"operator": "OR", "cpeMatch": [cpe_match(versionEndExcluding="1.18.0")]},
                {"operator": "OR", "cpeMatch": [cpe_match(versionStartIncluding="1.0.0")]},
            ],
        }
    )

    assert not vulnerability_matches(component("1.18.0"), affected)


def test_or_node_matches_when_one_alternative_is_the_detected_component() -> None:
    affected = nvd_cve(
        {
            "nodes": [
                {
                    "operator": "OR",
                    "cpeMatch": [
                        cpe_match("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"),
                        cpe_match(versionEndExcluding="1.20.0"),
                    ],
                }
            ]
        }
    )

    assert vulnerability_matches(component("1.18.0"), affected)
    assert not vulnerability_matches(component("1.20.0"), affected)


def test_any_matching_configuration_is_enough() -> None:
    affected = nvd_cve(
        {"nodes": [{"operator": "OR", "cpeMatch": [cpe_match(versionEndExcluding="1.0.0")]}]},
        {"nodes": [{"operator": "OR", "cpeMatch": [cpe_match(versionEndExcluding="2.0.0")]}]},
    )

    assert vulnerability_matches(component("1.18.0"), affected)


def test_nested_children_keep_their_own_operator() -> None:
    affected = nvd_cve(
        {
            "nodes": [
                {
                    "operator": "AND",
                    "cpeMatch": [cpe_match(versionEndExcluding="2.0.0")],
                    "children": [
                        {
                            "operator": "OR",
                            "cpeMatch": [cpe_match("cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*")],
                        }
                    ],
                }
            ]
        }
    )

    assert not vulnerability_matches(component("1.18.0"), affected)


@pytest.mark.parametrize(
    "configuration",
    [
        {"negate": True, "nodes": [{"operator": "OR", "cpeMatch": [cpe_match()]}]},
        {"nodes": [{"operator": "OR", "negate": True, "cpeMatch": [cpe_match()]}]},
        {"nodes": [{"operator": "XOR", "cpeMatch": [cpe_match()]}]},
        {"nodes": [{"operator": "OR", "cpeMatch": []}]},
        {"nodes": []},
        {
            "nodes": [
                {
                    "operator": "OR",
                    "cpeMatch": [cpe_match("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:windows:*")],
                }
            ]
        },
        {
            "nodes": [
                {"operator": "OR", "cpeMatch": [cpe_match("cpe:2.3:a:f5:nginx:*:*:fr:*:*:*:*:*")]}
            ]
        },
        {
            "nodes": [
                {"operator": "OR", "cpeMatch": [cpe_match("cpe:2.3:a:f5:nginx:*:beta:*:*:*:*:*:*")]}
            ]
        },
    ],
)
def test_unsupported_configurations_never_produce_a_match(configuration: dict) -> None:
    assert not vulnerability_matches(component("1.18.0"), nvd_cve(configuration))


@pytest.mark.parametrize(
    ("version", "criteria", "expected"),
    [
        # Reproduction de la revue : PHP 8.1.0 stable n'est pas 8.1.0 rc1.
        ("8.1.0", "cpe:2.3:a:php:php:8.1.0:rc1:*:*:*:*:*:*", False),
        ("8.1.0rc1", "cpe:2.3:a:php:php:8.1.0:rc1:*:*:*:*:*:*", True),
        ("8.1.0rc2", "cpe:2.3:a:php:php:8.1.0:rc1:*:*:*:*:*:*", False),
        ("8.1.0", "cpe:2.3:a:php:php:8.1.0:-:*:*:*:*:*:*", True),
        ("8.1.0", "cpe:2.3:a:php:php:8.1.0:*:*:*:*:*:*:*", True),
        ("8.1.1", "cpe:2.3:a:php:php:8.1.0:-:*:*:*:*:*:*", False),
        ("8.1.0", "cpe:2.3:a:php:php:8.1.0:beta1:*:*:*:*:*:*", False),
        ("8.1.0", "cpe:2.3:a:php:php:8.1.0:p1:*:*:*:*:*:*", False),
        ("8.1.0", "cpe:2.3:a:php:php:*:rc1:*:*:*:*:*:*", False),
    ],
)
def test_prerelease_and_update_fields_are_distinguished_from_stable_versions(
    version: str, criteria: str, expected: bool
) -> None:
    affected = cve(criteria=criteria)

    assert vulnerability_matches(component(version, name="php"), affected) is expected


def test_nvd_configuration_tree_is_preserved_by_the_parser() -> None:
    parsed = nvd_cve(
        {
            "operator": "AND",
            "nodes": [
                {"operator": "OR", "negate": False, "cpeMatch": [cpe_match()]},
                {"operator": "or", "negate": True, "cpeMatch": []},
            ],
        }
    )

    configuration = parsed.configurations[0]
    assert configuration.operator == "AND"
    assert [(node.operator, node.negate) for node in configuration.children] == [
        ("OR", False),
        ("OR", True),
    ]
    assert configuration.children[0].matches[0].criteria == NGINX_WILDCARD


def test_malformed_nvd_configurations_are_ignored_without_error() -> None:
    parsed = _parse_cve(
        {
            "cve": {
                "id": "CVE-2026-0101",
                "configurations": ["x", {"nodes": "x"}, {"nodes": [1, {"cpeMatch": "x"}]}],
            }
        }
    )

    assert parsed is not None
    assert not vulnerability_matches(component("1.18.0"), parsed)


# --- Confiance ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("component_confidence", "expected"),
    [
        (Confidence.POSSIBLE, Confidence.POSSIBLE),
        (Confidence.PROBABLE, Confidence.PROBABLE),
        # Une version ne prouve jamais l'exploitabilité : jamais au-dessus de « probable ».
        (Confidence.CONFIRMED, Confidence.PROBABLE),
    ],
)
def test_finding_confidence_follows_the_component_and_is_never_raised(
    component_confidence: Confidence, expected: Confidence
) -> None:
    detected = Component("nginx", "1.18.0", (), component_confidence)

    findings = correlate(detected, (cve(),), kev=frozenset(), epss={})

    assert findings[0].confidence is expected
    assert finding_confidence(component_confidence) is expected


def test_unknown_kev_is_reported_as_unknown_not_as_not_listed() -> None:
    findings = correlate(component(), (cve(cvss=5.0),), kev=None, epss={"CVE-2026-0001": 0.5})

    assert findings[0].kev is None
    assert findings[0].priority == 500 + 50


# --- Régression observée sur une réponse NVD réelle (nginx, CVE-2022-41741) -------------------

OPEN_SOURCE_NGINX = "cpe:2.3:a:f5:nginx:*:*:*:*:open_source:*:*:*"


def test_real_nvd_open_source_edition_is_not_a_false_negative() -> None:
    payload = json.loads((FIXTURES / "nvd/nginx-open-source.json").read_text(encoding="utf-8"))
    parsed = _parse_cve(payload["vulnerabilities"][0])

    assert parsed is not None
    assert vulnerability_matches(component("1.18.0"), parsed)
    assert vulnerability_matches(component("1.22.0"), parsed)
    assert not vulnerability_matches(component("1.22.1"), parsed)
    assert not vulnerability_matches(component("1.1.2"), parsed)


def test_only_the_open_source_software_edition_is_accepted() -> None:
    open_source = cve(criteria=OPEN_SOURCE_NGINX, version_end_excluding="1.20.0")
    plus = cve(criteria="cpe:2.3:a:f5:nginx:*:*:*:*:plus:*:*:*", version_end_excluding="1.20.0")
    wrong_slot = cve(
        criteria="cpe:2.3:a:f5:nginx:*:*:open_source:*:*:*:*:*", version_end_excluding="1.20.0"
    )

    assert vulnerability_matches(component("1.18.0"), open_source)
    assert not vulnerability_matches(component("1.18.0"), plus)
    assert not vulnerability_matches(component("1.18.0"), wrong_slot)


# --- A version with thousands of digits is not a number for Python ---------------------------

LONG_VERSIONS = {
    "exact version": {"criteria": f"cpe:2.3:a:f5:nginx:{'9' * 5000}:*:*:*:*:*:*:*"},
    "start": {"version_start_including": "9" * 5000},
    "end": {"version_end_excluding": "9" * 5000},
}


@pytest.mark.parametrize("values", LONG_VERSIONS.values(), ids=LONG_VERSIONS)
def test_an_unreadable_version_of_the_nvd_never_matches(values: dict) -> None:
    assert not vulnerability_matches(component("1.18.0"), cve(**values))


def test_an_unreadable_detected_version_never_matches() -> None:
    assert not vulnerability_matches(component("9" * 5000), cve(version_end_excluding="2"))
