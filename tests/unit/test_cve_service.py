from dataclasses import replace

import httpx
import pytest

from patchwork.cve.cache import SQLiteCache
from patchwork.cve.enrichment import EPSSClient, KEVClient
from patchwork.cve.nvd import NVDClient
from patchwork.cve.service import CVEService
from patchwork.models import Component, Confidence
from tests.fakes import RecordingSleeper, RecordingTransport

DAY = 86_400
NGINX = Component("nginx", "1.18.0", (), Confidence.PROBABLE)
PHP = Component("php", "7.4.3", (), Confidence.PROBABLE)

#: The vendor of each product, and its CVE. The two products of nginx have the same one.
PRODUCTS = {
    "nginx": ("f5", "CVE-2026-NGINX"),
    "nginx_open_source": ("f5", "CVE-2026-NGINX"),
    "php": ("php", "CVE-2026-PHP"),
}


def cpe_match(product: str, cve_id: str) -> dict:
    """What the NVD says about a product: no version is given if the CVE ends with "-ANY"."""
    criteria = f"cpe:2.3:a:{PRODUCTS[product][0]}:{product}:*:*:*:*:*:*:*:*"
    limit = {} if cve_id.endswith("-ANY") else {"versionEndExcluding": "99"}
    return {"vulnerable": True, "criteria": criteria, **limit}


def nvd_body(product: str, *others: str) -> dict:
    return {
        "resultsPerPage": 1 + len(others),
        "startIndex": 0,
        "totalResults": 1 + len(others),
        "vulnerabilities": [
            {
                "cve": {
                    "id": cve_id,
                    "descriptions": [{"lang": "en", "value": "synthétique"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]},
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "operator": "OR",
                                    "cpeMatch": [cpe_match(product, cve_id)],
                                }
                            ]
                        }
                    ],
                }
            }
            for cve_id in (PRODUCTS[product][1], *others)
        ],
    }


class Network:
    """Fausses sources publiques, avec pannes configurables par source."""

    def __init__(self) -> None:
        self.down: set[str] = set()
        self.others: dict[str, list[str]] = {}  # other CVEs of a product
        self.requests: list[httpx.Request] = []

    def transport(self, source: str) -> RecordingTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            if source in self.down:
                return httpx.Response(503)
            if source == "nvd":
                product = request.url.params["cpeName"].split(":")[4]
                if product in self.down:
                    return httpx.Response(503)
                body = nvd_body(product, *self.others.get(product, ()))
                if f"{product} cut" in self.down:
                    body["totalResults"] += 1
                return httpx.Response(200, json=body)
            if source == "kev":
                return httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2026-NGINX"}]})
            ids = request.url.params["cve"].split(",")
            return httpx.Response(200, json={"data": [{"cve": i, "epss": "0.5"} for i in ids]})

        return RecordingTransport(handler)


def build(tmp_path, network: Network, now: list[float], *, allow_stale: bool = False) -> CVEService:
    cache = SQLiteCache(tmp_path / "cache.sqlite3", clock=lambda: now[0])
    options = {"allow_stale": allow_stale, "sleeper": RecordingSleeper(), "jitter": lambda: 0.0}
    return CVEService(
        NVDClient(cache, transport=network.transport("nvd"), **options),
        KEVClient(cache, transport=network.transport("kev"), **options),
        EPSSClient(cache, transport=network.transport("epss"), **options),
    )


@pytest.mark.asyncio
async def test_all_sources_available(tmp_path) -> None:
    service = build(tmp_path, Network(), [1_000_000.0])

    assessment = await service.assess([NGINX, PHP])

    assert [finding.cve_id for finding in assessment.findings] == ["CVE-2026-NGINX", "CVE-2026-PHP"]
    assert assessment.findings[0].kev is True
    assert assessment.findings[1].kev is False
    assert assessment.findings[0].epss == 0.5
    assert assessment.complete
    assert assessment.kev_available and assessment.epss_available
    assert assessment.stale_sources == {}


def asked(network: Network) -> list[str]:
    """The versions that the NVD was asked about, with their product."""
    names = [request.url.params.get("cpeName") for request in network.requests]
    return [":".join(name.split(":")[4:6]) for name in names if name]


@pytest.mark.asyncio
async def test_a_partial_version_is_not_sent_to_the_nvd(tmp_path) -> None:
    network = Network()
    service = build(tmp_path, network, [1_000_000.0])

    assessment = await service.assess([replace(NGINX, version="1.18"), PHP])

    assert asked(network) == ["php:7.4.3"]
    assert [finding.component for finding in assessment.findings] == [PHP]
    assert (assessment.assessed, assessment.unassessed) == ((PHP,), ())
    assert assessment.complete


@pytest.mark.asyncio
async def test_each_version_of_a_technology_is_compared(tmp_path) -> None:
    network = Network()
    service = build(tmp_path, network, [1_000_000.0])
    old = replace(NGINX, version="1.10.3")

    assessment = await service.assess([NGINX, old])

    assert asked(network) == [
        "nginx:1.18.0", "nginx_open_source:1.18.0", "nginx:1.10.3", "nginx_open_source:1.10.3",
    ]  # fmt: skip
    assert assessment.assessed == (NGINX, old)
    assert [(item.cve_id, item.component) for item in assessment.findings] == [
        ("CVE-2026-NGINX", NGINX),
        ("CVE-2026-NGINX", old),
    ]


@pytest.mark.asyncio
async def test_the_cves_of_the_two_products_of_nginx_are_put_together(tmp_path) -> None:
    network = Network()
    network.others = {"nginx": ["CVE-2026-1"], "nginx_open_source": ["CVE-2026-2"]}

    assessment = await build(tmp_path, network, [1_000_000.0]).assess([NGINX])

    # "CVE-2026-NGINX" is in both answers: it is counted once.
    assert [finding.cve_id for finding in assessment.findings] == [
        "CVE-2026-NGINX", "CVE-2026-1", "CVE-2026-2",
    ]  # fmt: skip
    assert assessment.complete


@pytest.mark.asyncio
async def test_a_cve_to_be_verified_comes_after_those_of_every_component(tmp_path) -> None:
    network = Network()
    network.others = {"php": ["CVE-2026-0-ANY"]}

    assessment = await build(tmp_path, network, [1_000_000.0]).assess([PHP, NGINX])

    assert [(item.cve_id, item.confidence) for item in assessment.findings] == [
        ("CVE-2026-NGINX", Confidence.PROBABLE),
        ("CVE-2026-PHP", Confidence.PROBABLE),
        ("CVE-2026-0-ANY", Confidence.POSSIBLE),
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("missing", ["nginx", "nginx_open_source"])
@pytest.mark.parametrize("cut", [False, True], ids=["unavailable", "incomplete"])
async def test_nginx_is_not_assessed_with_only_one_of_its_products(
    tmp_path, missing: str, cut: bool
) -> None:
    network = Network()
    network.down.add(f"{missing} cut" if cut else missing)

    assessment = await build(tmp_path, network, [1_000_000.0]).assess([PHP, NGINX])

    assert (assessment.assessed, assessment.unassessed) == ((PHP,), (NGINX,))
    assert assessment.incomplete == ((NGINX,) if cut else ())
    assert [finding.component for finding in assessment.findings] == [PHP]


@pytest.mark.asyncio
async def test_kev_outage_keeps_nvd_findings_and_marks_kev_unavailable(tmp_path) -> None:
    network = Network()
    network.down.add("kev")
    service = build(tmp_path, network, [1_000_000.0])

    assessment = await service.assess([NGINX, PHP])

    assert len(assessment.findings) == 2
    assert all(finding.kev is None for finding in assessment.findings)
    assert all(finding.epss == 0.5 for finding in assessment.findings)
    assert assessment.kev_available is False
    assert assessment.epss_available is True
    assert assessment.complete


@pytest.mark.asyncio
async def test_epss_outage_keeps_nvd_and_kev_results(tmp_path) -> None:
    network = Network()
    network.down.add("epss")
    service = build(tmp_path, network, [1_000_000.0])

    assessment = await service.assess([NGINX, PHP])

    assert len(assessment.findings) == 2
    assert assessment.findings[0].kev is True
    assert all(finding.epss is None for finding in assessment.findings)
    assert assessment.epss_available is False
    assert assessment.kev_available is True


@pytest.mark.asyncio
async def test_kev_and_epss_outages_together_still_return_nvd_correlations(tmp_path) -> None:
    network = Network()
    network.down |= {"kev", "epss"}
    service = build(tmp_path, network, [1_000_000.0])

    assessment = await service.assess([NGINX])

    assert [finding.cve_id for finding in assessment.findings] == ["CVE-2026-NGINX"]
    assert assessment.kev_available is False
    assert assessment.epss_available is False


@pytest.mark.asyncio
async def test_nvd_outage_for_one_component_keeps_the_others(tmp_path) -> None:
    network = Network()
    network.down.add("php")
    service = build(tmp_path, network, [1_000_000.0])

    assessment = await service.assess([NGINX, PHP])

    assert [finding.cve_id for finding in assessment.findings] == ["CVE-2026-NGINX"]
    assert assessment.assessed == (NGINX,)
    assert assessment.unassessed == (PHP,)
    assert not assessment.complete


@pytest.mark.asyncio
async def test_total_nvd_outage_without_any_cache_yields_no_assessed_component(tmp_path) -> None:
    network = Network()
    network.down.add("nvd")
    service = build(tmp_path, network, [1_000_000.0], allow_stale=True)

    assessment = await service.assess([NGINX, PHP])

    assert assessment.findings == ()
    assert assessment.assessed == ()
    assert assessment.unassessed == (NGINX, PHP)
    assert not assessment.complete


@pytest.mark.asyncio
async def test_offline_run_is_served_by_the_fresh_cache(tmp_path) -> None:
    now = [1_000_000.0]
    online = build(tmp_path, Network(), now)
    first = await online.assess([NGINX, PHP])

    now[0] += DAY - 1
    offline_network = Network()
    offline_network.down |= {"nvd", "kev", "epss"}
    offline = build(tmp_path, offline_network, now)
    second = await offline.assess([NGINX, PHP])

    assert offline_network.requests == []
    assert second.findings == first.findings
    assert second.stale_sources == {}
    assert second.complete


@pytest.mark.asyncio
async def test_expired_cache_is_not_used_without_explicit_permission(tmp_path) -> None:
    now = [1_000_000.0]
    await build(tmp_path, Network(), now).assess([NGINX])

    now[0] += 3 * DAY
    outage = Network()
    outage.down |= {"nvd", "kev", "epss"}
    assessment = await build(tmp_path, outage, now).assess([NGINX])

    assert assessment.findings == ()
    assert assessment.unassessed == (NGINX,)
    assert assessment.stale_sources == {}


@pytest.mark.asyncio
async def test_expired_cache_is_used_and_flagged_when_explicitly_allowed(tmp_path) -> None:
    now = [1_000_000.0]
    await build(tmp_path, Network(), now).assess([NGINX])
    fetched_at = now[0]

    now[0] += 3 * DAY
    outage = Network()
    outage.down |= {"nvd", "kev", "epss"}
    assessment = await build(tmp_path, outage, now, allow_stale=True).assess([NGINX])

    assert [finding.cve_id for finding in assessment.findings] == ["CVE-2026-NGINX"]
    assert assessment.findings[0].kev is True
    assert assessment.complete
    assert assessment.stale_sources == {"nvd": fetched_at, "kev": fetched_at, "epss": fetched_at}


@pytest.mark.asyncio
async def test_only_the_unavailable_sources_are_reported_stale(tmp_path) -> None:
    now = [1_000_000.0]
    await build(tmp_path, Network(), now).assess([NGINX])
    fetched_at = now[0]

    now[0] += 3 * DAY
    partial = Network()
    partial.down.add("kev")
    assessment = await build(tmp_path, partial, now, allow_stale=True).assess([NGINX])

    assert assessment.stale_sources == {"kev": fetched_at}
    assert assessment.kev_available is True
    assert assessment.findings[0].kev is True
