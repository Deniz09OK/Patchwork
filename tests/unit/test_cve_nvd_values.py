"""A value of the NVD that cannot be read: it is ignored alone, or the whole answer is damaged.

A damaged answer is never cached, and its component is "not assessed": a list with a missing CVE
is never shown as complete.
"""

import json

import httpx
import pytest

from patchwork.cve.cache import SQLiteCache
from patchwork.cve.enrichment import EPSSClient, KEVClient
from patchwork.cve.errors import IncompleteDataError
from patchwork.cve.nvd import NVDClient, _parse_cve
from patchwork.cve.service import CVEService
from patchwork.models import Component, Confidence
from tests.fakes import RecordingTransport, no_sleep, nvd_page

CPE = "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"
NGINX = Component("nginx", "1.18.0", (), Confidence.PROBABLE)


def nested(depth: int) -> str:
    """A CVE whose nodes contain each other. ``json.dumps`` could not write it."""
    nodes = '{"operator": "OR", "children": [' * depth + "]}" * depth
    text = json.dumps(nvd_page([{"cve": {"id": "CVE-2026-0001", "configurations": "HERE"}}]))
    return text.replace('"HERE"', f'[{{"nodes": [{nodes}]}}]')


def item(cve_id: str) -> str:
    return json.dumps(nvd_page([{"cve": {"id": cve_id}}]))


DAMAGED = {
    "nodes nested too deeply for the correlation": (nested(900), "nested too deeply"),
    "half a character in an identifier": (item("CVE-2026-\ud800"), "unreadable identifier"),
    "accent in an identifier": (item("CVE-2026-\u00e9"), "unreadable identifier"),
    "endless identifier": (item("CVE-2026-" + "9" * 70_000), "unreadable identifier"),
}
each_damaged_answer = pytest.mark.parametrize(
    ("body", "reason"), DAMAGED.values(), ids=DAMAGED.keys()
)


def nvd_client(tmp_path, body: str) -> tuple[NVDClient, RecordingTransport]:
    transport = RecordingTransport(lambda request: httpx.Response(200, content=body.encode()))
    cache = SQLiteCache(tmp_path / "cache.sqlite3")
    return NVDClient(cache, transport=transport, sleeper=no_sleep), transport


@pytest.mark.asyncio
@each_damaged_answer
async def test_a_damaged_answer_is_refused_and_not_cached(tmp_path, body: str, reason: str) -> None:
    client, transport = nvd_client(tmp_path, body)

    for _ in range(2):
        with pytest.raises(IncompleteDataError, match=reason):
            await client.vulnerabilities(CPE)

    assert len(transport.requests) == 2
    await client.aclose()


@pytest.mark.asyncio
@each_damaged_answer
async def test_the_component_of_a_damaged_answer_is_not_assessed(
    tmp_path, body: str, reason: str
) -> None:
    nvd, _ = nvd_client(tmp_path, body)
    empty = RecordingTransport(lambda request: httpx.Response(200, json={}))
    options = {"transport": empty, "sleeper": no_sleep}
    async with (
        nvd,
        KEVClient(nvd.cache, **options) as kev,
        EPSSClient(nvd.cache, **options) as epss,
    ):
        assessment = await CVEService(nvd, kev, epss).assess([NGINX])

    assert (assessment.assessed, assessment.unassessed) == ((), (NGINX,))


@pytest.mark.asyncio
async def test_ordinary_nested_nodes_are_still_read(tmp_path) -> None:
    client, _ = nvd_client(tmp_path, nested(20))

    assert [cve.id for cve in await client.vulnerabilities(CPE)] == ["CVE-2026-0001"]
    await client.aclose()


def test_half_a_character_of_a_description_is_replaced() -> None:
    value = json.loads(
        r'"a \ud800 \ud83d\ude00"'
    )  # one half alone, then the two halves of an emoji

    parsed = _parse_cve(
        {"cve": {"id": "CVE-2026-0001", "descriptions": [{"lang": "en", "value": value}]}}
    )

    assert parsed is not None and parsed.description == "a \ufffd \U0001f600"


def score(**metrics: object) -> float | None:
    entries = {name: [{"cvssData": {"baseScore": value}}] for name, value in metrics.items()}
    parsed = _parse_cve({"cve": {"id": "CVE-2026-0001", "metrics": entries}})
    assert parsed is not None
    return parsed.cvss


@pytest.mark.parametrize(
    "value",
    [float("nan"), float("inf"), float("-inf"), 10**400, -(10**400), -0.1, 10.1, True, "9.8", None],
    ids=lambda value: str(value)[:12],
)
def test_a_score_that_is_not_between_0_and_10_is_ignored(value: object) -> None:
    assert score(cvssMetricV31=value) is None
    assert score(cvssMetricV31=value, cvssMetricV2=5.0) == 5.0


@pytest.mark.parametrize("value", [0, 0.0, 9.8, 10, 10.0])
def test_every_real_score_is_kept(value: float) -> None:
    assert score(cvssMetricV31=value, cvssMetricV2=5.0) == float(value)


def test_the_versions_of_cvss_have_an_order() -> None:
    values = {"cvssMetricV2": 2.0, "cvssMetricV40": 4.0, "cvssMetricV30": 3.0, "cvssMetricV31": 3.1}

    for expected in (3.1, 3.0, 4.0, 2.0):
        assert score(**values) == expected
        values = {name: value for name, value in values.items() if value != expected}
    assert score(**values) is None


@pytest.mark.parametrize(
    ("entries", "expected"),
    [
        ([("Secondary", 8.7), ("Primary", 9.8)], 9.8),
        ([("Secondary", 9.8), ("Primary", 6.5)], 6.5),
        ([("Primary", 6.5), ("Secondary", 9.8)], 6.5),
        ([("Secondary", 5.9), ("Secondary", 7.5), ("Secondary", 3.1)], 7.5),
        ([("Primary", "9.8"), ("Secondary", 7.5)], 7.5),
        ([(None, 4.0), ("Primary", 0.0)], 0.0),
    ],
    ids=["primary", "lower primary", "first", "highest", "unreadable primary", "zero"],
)
def test_the_primary_score_wins_then_the_highest(entries: list, expected: float) -> None:
    metrics = {
        "cvssMetricV31": [
            "x", {"type": "Primary"},
            *({"type": kind, "cvssData": {"baseScore": value}} for kind, value in entries),
        ],
        "cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": 10.0}}],
    }  # fmt: skip

    parsed = _parse_cve({"cve": {"id": "CVE-2026-0001", "metrics": metrics}})

    assert parsed is not None and parsed.cvss == expected
