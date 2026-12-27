"""The reference set: 28 versions, with the exact list of the CVEs that the NVD gives for each one.

Its records are public data of the NVD, reduced to what Patchwork reads. The lists were computed
without the code of Patchwork (see the header of ``benchmark.yaml``).
"""

import json
from pathlib import Path

import pytest
import yaml

from patchwork.cve.correlate import correlate
from patchwork.cve.nvd import _read_page
from patchwork.models import Component, Confidence, CVEFinding

REFERENCE = Path(__file__).parent.parent / "fixtures" / "reference"
VERSIONS = yaml.safe_load((REFERENCE / "benchmark.yaml").read_text(encoding="utf-8"))
ITEMS = json.loads((REFERENCE / "nvd.json").read_text(encoding="utf-8"))["vulnerabilities"]
PAGE = {"startIndex": 0, "resultsPerPage": len(ITEMS), "totalResults": len(ITEMS)}
RECORDS = tuple(_read_page({**PAGE, "vulnerabilities": ITEMS}, 0)[0])
KEV = frozenset(
    item["cveID"]
    for item in json.loads((REFERENCE / "kev.json").read_text(encoding="utf-8"))["vulnerabilities"]
)


def findings_of(name: str, version: str) -> tuple[CVEFinding, ...]:
    component = Component(name, version, (), Confidence.PROBABLE)
    return correlate(component, RECORDS, kev=KEV, epss={})


def test_the_reference_set_is_whole() -> None:
    assert len(VERSIONS) == 28
    assert sum(len(expected["affected"]) for expected in VERSIONS) == 787
    assert (len(RECORDS), len(KEV)) == (468, 24)


@pytest.mark.parametrize(
    "expected", VERSIONS, ids=[f"{item['component']} {item['version']}" for item in VERSIONS]
)
def test_the_cves_of_a_version_are_those_of_the_reference_set(expected: dict) -> None:
    findings = findings_of(expected["component"], expected["version"])
    sure = {item.cve_id for item in findings if item.confidence is Confidence.PROBABLE}
    reasons = {item.cve_id: item.to_verify for item in findings if item.cve_id not in sure}

    assert sure - set(expected.get("accepted", ())) == set(expected["affected"])
    assert reasons == {
        **dict.fromkeys(
            expected.get("windows_only", ()),
            ("NVD limits this CVE to an operating system that Patchwork does not detect: windows",),
        ),
        **dict.fromkeys(
            expected.get("without_version", ()),
            (f"NVD does not say which versions of {expected['component']} this CVE affects",),
        ),
    }


def test_a_cve_to_be_verified_is_never_the_first_one() -> None:
    findings = findings_of("php", "8.1.28")
    by_priority = sorted(findings, key=lambda item: (-item.priority, item.cve_id))

    assert by_priority[0].cve_id == "CVE-2024-4577"  # it is exploited, but only on Windows
    assert [item.cve_id for item in findings][-2:] == ["CVE-2024-4577", "CVE-2007-3205"]
