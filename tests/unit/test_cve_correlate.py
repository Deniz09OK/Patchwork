import json
import re
from dataclasses import replace
from pathlib import Path

import pytest
from packaging.version import Version

from patchwork.cve.correlate import (
    _CPE_NAMES,
    NotCompared,
    component_cpes,
    correlate,
    finding_confidence,
    is_partial,
    mapped_components,
    not_compared,
    reasons_to_verify,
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

ROOT = Path(__file__).parents[2]
FIXTURES = ROOT / "tests" / "fixtures"
NGINX_WILDCARD = "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"


def component(version: str | None = "1.18.0", name: str = "nginx") -> Component:
    return Component(name=name, version=version, evidence=(), confidence=Confidence.PROBABLE)


def cve(cve_id: str = "CVE-2026-0001", **match_values) -> CVE:
    criteria = match_values.pop("criteria", NGINX_WILDCARD)
    match_values.setdefault("version_end_excluding", "99")  # without a limit, nothing is sure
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


@pytest.mark.parametrize(
    ("name", "version", "reason"),
    [
        ("apache", "2.4.49", None),
        ("jquery", "1.7", None),
        ("apache", "2.4", NotCompared.PARTIAL_VERSION),
        ("jquery", "3", NotCompared.PARTIAL_VERSION),
        ("jquery", None, NotCompared.UNKNOWN_VERSION),
        ("bootstrap", "3.3.7", NotCompared.TECHNOLOGY),
        ("bootstrap", "4", NotCompared.TECHNOLOGY),
        ("jenkins", None, NotCompared.TECHNOLOGY),  # its version would change nothing
    ],
)
def test_the_reason_to_leave_a_component_out(name, version, reason) -> None:
    assert not_compared(name, version) is reason
    if reason is not None:
        assert not vulnerability_matches(component(version, name), cve())


# How the documentation writes the names of the technologies that are compared.
WRITTEN = {
    "apache": "Apache",
    "drupal": "Drupal",
    "express": "Express",
    "jquery": "jQuery",
    "nginx": "nginx",
    "php": "PHP",
    "python": "Python",
    "wordpress": "WordPress",
}


@pytest.mark.parametrize(
    ("path", "count", "last"),
    [
        ("README.md", "8 technologies", "and"),
        ("README.fr.md", "8 technologies", "et"),
        ("docs/usage.md", "8 technologies", "and"),
        ("docs/fr/usage.md", "8 technologies", "et"),
        ("docs/architecture.md", "8 technologies", "and"),
        ("docs/fr/architecture.md", "8 technologies", "et"),
    ],
)
def test_the_documentation_lists_the_technologies_that_are_compared(path, count, last) -> None:
    text = " ".join((ROOT / path).read_text(encoding="utf-8").split())
    listed = re.search(rf"{count} [^.]*?: ((?:\w+, )+\w+) {last} (\w+)", text)

    assert listed is not None
    found = [*listed[1].split(", "), listed[2]]
    assert sorted(found) == sorted(WRITTEN[name] for name in mapped_components())
    assert f"{len(found)} technologies" == count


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
    assert component_cpes(component(name="express")) == (
        "cpe:2.3:a:openjsf:express:*:*:*:*:*:*:*:*",
    )
    assert component_cpes(component(), version="1.18.0") == (
        "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*",
        "cpe:2.3:a:f5:nginx_open_source:1.18.0:*:*:*:*:*:*:*",
    )
    assert component_cpes(component(name="unknown")) == ()


def test_nginx_is_two_products_of_the_nvd() -> None:
    other_name = "cpe:2.3:a:f5:nginx_open_source:*:*:*:*:*:*:*:*"
    other_product = "cpe:2.3:a:f5:nginx_plus:*:*:*:*:*:*:*:*"

    assert vulnerability_matches(component("1.18.0"), cve(criteria=other_name))
    assert not vulnerability_matches(
        component("1.18.0"), cve(criteria=other_name, version_end_excluding="1.18.0")
    )
    assert not vulnerability_matches(component("1.18.0"), cve(criteria=other_product))


@pytest.mark.parametrize(
    ("fields", "expected"),
    [("*:node.js", True), ("*:wordpress", False), ("node.js:*", False)],
    ids=["Node.js", "another platform", "another field"],
)
def test_the_platform_of_a_library_can_be_node_js(fields: str, expected: bool) -> None:
    for name, product in (("express", "openjsf:express"), ("jquery", "jquery:jquery")):
        criteria = f"cpe:2.3:a:{product}:*:*:*:*:{fields}:*:*"

        assert vulnerability_matches(component("1.7.1", name), cve(criteria=criteria)) is expected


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
    assert reasons_to_verify(component("1.18.0"), nvd_cve(configuration)) == ()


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
    assert reasons_to_verify(component("1.18.0"), cve(**values)) == ()


@pytest.mark.parametrize("version", ["9" * 5000, "1.18.0-custom"])
def test_an_unreadable_detected_version_never_matches(version: str) -> None:
    without_limit = nvd_cve(one_of(cpe_match()))

    assert not vulnerability_matches(component(version), cve(version_end_excluding="2"))
    assert reasons_to_verify(component(version), without_limit) == ()


# --- CVEs to be verified: an operating system is required, or no version is given ------------

AFFECTED = cpe_match(versionEndExcluding="1.20.0")
FIXED = cpe_match(versionEndExcluding="1.10.0")
WITHOUT_VERSION = cpe_match()
WINDOWS = "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"
ON_WINDOWS = cpe_match(WINDOWS, vulnerable=False)
ON_LINUX = cpe_match("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", vulnerable=False)
MODULE = cpe_match("cpe:2.3:a:other:module:*:*:*:*:*:*:*:*")
WITH_PRODUCT = cpe_match("cpe:2.3:a:other:server:-:*:*:*:*:*:*:*", vulnerable=False)
ON_HARDWARE = cpe_match("cpe:2.3:h:other:board:-:*:*:*:*:*:*:*", vulnerable=False)

ONE_SYSTEM = "NVD limits this CVE to an operating system that Patchwork does not detect: windows"
TWO_SYSTEMS = (
    "NVD limits this CVE to operating systems that Patchwork does not detect: linux kernel, windows"
)
NO_VERSION = "NVD does not say which versions of nginx this CVE affects"


def one_of(*matches: dict) -> dict:
    return {"nodes": [{"operator": "OR", "cpeMatch": list(matches)}]}


def all_of(*nodes: list[dict]) -> dict:
    return {
        "operator": "AND",
        "nodes": [{"operator": "OR", "cpeMatch": matches} for matches in nodes],
    }


@pytest.mark.parametrize(
    ("configurations", "reasons"),
    [
        ([all_of([AFFECTED], [ON_WINDOWS])], (ONE_SYSTEM,)),
        ([all_of([FIXED, AFFECTED], [ON_WINDOWS, ON_LINUX])], (TWO_SYSTEMS,)),
        ([{"nodes": [{"operator": "AND", "cpeMatch": [AFFECTED, ON_WINDOWS]}]}], (ONE_SYSTEM,)),
        ([one_of(FIXED), all_of([AFFECTED], [ON_WINDOWS])], (ONE_SYSTEM,)),
        ([one_of(MODULE), all_of([AFFECTED], [ON_WINDOWS])], (ONE_SYSTEM,)),
        ([one_of(WITHOUT_VERSION)], (NO_VERSION,)),
        ([one_of(MODULE, FIXED, WITHOUT_VERSION)], (NO_VERSION,)),
        ([all_of([WITHOUT_VERSION], [ON_WINDOWS])], (ONE_SYSTEM, NO_VERSION)),
        ([all_of([AFFECTED], [ON_WINDOWS]), all_of([AFFECTED], [ON_LINUX])], (TWO_SYSTEMS,)),
        ([all_of([AFFECTED], [ON_WINDOWS]), one_of(WITHOUT_VERSION)], (NO_VERSION,)),
        ([all_of([AFFECTED], [FIXED, ON_WINDOWS])], (ONE_SYSTEM,)),
    ],
    ids=[
        "one system", "two systems", "same node", "second configuration", "after a module",
        "no version", "no version among others", "both", "a system for each", "a system or not",
        "a system or a fixed version",
    ],
)  # fmt: skip
def test_a_cve_that_a_scan_cannot_check_is_to_be_verified(
    configurations: list[dict], reasons: tuple[str, ...]
) -> None:
    affected = nvd_cve(*configurations)

    assert not vulnerability_matches(component("1.18.0"), affected)
    assert reasons_to_verify(component("1.18.0"), affected) == reasons
    assert reasons_to_verify(component("1.18"), affected) == ()  # a partial version


@pytest.mark.parametrize(
    "configuration",
    [
        all_of([FIXED], [ON_WINDOWS]),
        all_of([AFFECTED], [ON_WINDOWS], [MODULE]),
        all_of([AFFECTED], [MODULE]),
        all_of([AFFECTED], [WITH_PRODUCT]),
        all_of([AFFECTED], [ON_WINDOWS, WITH_PRODUCT]),
        all_of([AFFECTED], [ON_HARDWARE]),
        all_of([AFFECTED], [cpe_match(WINDOWS)]),
        all_of([WITHOUT_VERSION], [MODULE]),
        one_of(cpe_match(vulnerable=False)),
        one_of(ON_WINDOWS),
        one_of(FIXED, ON_WINDOWS),
        all_of([ON_WINDOWS], [ON_LINUX]),
        one_of(cpe_match(NGINX_WILDCARD.replace(":a:", ":o:"), versionEndExcluding="1.20.0")),
        {
            "operator": "AND",
            "nodes": [
                {"operator": "AND", "cpeMatch": [AFFECTED, ON_WINDOWS]},
                {"operator": "AND", "cpeMatch": []},
            ],
        },
    ],
    ids=[
        "fixed version", "system and module", "module", "other product", "system or product",
        "hardware", "vulnerable system", "module without a version", "not vulnerable", "system",
        "fixed version or system", "two systems alone", "other type", "empty part",
    ],
)  # fmt: skip
def test_a_cve_of_something_else_is_left_out(configuration: dict) -> None:
    affected = nvd_cve(configuration)

    assert not vulnerability_matches(component("1.18.0"), affected)
    assert reasons_to_verify(component("1.18.0"), affected) == ()


@pytest.mark.parametrize("other", [all_of([AFFECTED], [ON_WINDOWS]), one_of(WITHOUT_VERSION)])
def test_one_sure_configuration_makes_the_cve_sure(other: dict) -> None:
    for configurations in ([other, one_of(AFFECTED)], [one_of(AFFECTED), other]):
        affected = nvd_cve(*configurations)

        assert vulnerability_matches(component("1.18.0"), affected)
        assert reasons_to_verify(component("1.18.0"), affected) == ()


@pytest.mark.parametrize(
    ("product", "name"),
    [
        ("windows_server_2012", "windows server 2012"),
        ("z\\/os", "z/os"),
        ("win\x1b[31m\u202edows", "win 31m dows"),
        ("w" * 100, "w" * 64),
        ("*", None),
    ],
)
def test_the_name_of_a_system_is_safe_to_show(product: str, name: str | None) -> None:
    system = cpe_match(f"cpe:2.3:o:vendor:{product}:-:*:*:*:*:*:*:*", vulnerable=False)

    reasons = reasons_to_verify(component("1.18.0"), nvd_cve(all_of([AFFECTED], [system])))

    assert reasons == ((ONE_SYSTEM.replace("windows", name),) if name else ())


def test_a_cve_to_be_verified_comes_last_and_keeps_its_priority() -> None:
    on_windows = replace(nvd_cve(all_of([AFFECTED], [ON_WINDOWS])), cvss=9.8)

    last, first = cve("CVE-2026-0002", cvss=None), cve("CVE-2026-0001", cvss=5.0)
    findings = correlate(
        component(), (on_windows, last, first), kev=frozenset({on_windows.id}), epss={}
    )

    assert [(item.cve_id, item.priority, item.confidence, item.to_verify) for item in findings] == [
        ("CVE-2026-0001", 50, Confidence.PROBABLE, ()),
        ("CVE-2026-0002", 0, Confidence.PROBABLE, ()),
        ("CVE-2026-0100", 10_098, Confidence.POSSIBLE, (ONE_SYSTEM,)),
    ]
