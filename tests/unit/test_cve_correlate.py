import pytest
from packaging.version import Version

from patchwork.cve.correlate import component_cpe, correlate, vulnerability_matches
from patchwork.cve.service import CVEService
from patchwork.models import (
    CVE,
    Component,
    Confidence,
    CPEMatch,
    Severity,
)

NGINX_WILDCARD = "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"


def component(version: str | None = "1.18.0", name: str = "nginx") -> Component:
    return Component(name=name, version=version, evidence=(), confidence=Confidence.PROBABLE)


def cve(cve_id: str = "CVE-2026-0001", **match_values) -> CVE:
    criteria = match_values.pop("criteria", NGINX_WILDCARD)
    return CVE(
        id=cve_id,
        description="Fixture synthétique",
        cvss=match_values.pop("cvss", 9.8),
        matches=(CPEMatch(criteria=criteria, vulnerable=True, **match_values),),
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
        matches=(CPEMatch(criteria=NGINX_WILDCARD, vulnerable=False),),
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
        async def vulnerabilities(self, cpe_name: str):
            assert cpe_name.split(":")[5] == "1.18.0"
            return (cve(),)

    class FakeKEV:
        async def known_exploited(self):
            return frozenset()

    class FakeEPSS:
        async def scores(self, cve_ids: frozenset[str]):
            return {cve_id: 0.2 for cve_id in cve_ids}

    service = CVEService(FakeNVD(), FakeKEV(), FakeEPSS())

    findings = await service.assess([component(), component(None), component(name="unknown")])

    assert len(findings) == 1
    assert findings[0].epss == 0.2


def test_packaging_handles_prerelease_ordering() -> None:
    assert Version("1.18.0rc1") < Version("1.18.0")
