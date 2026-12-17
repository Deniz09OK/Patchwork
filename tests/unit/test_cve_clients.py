import json
from pathlib import Path

import httpx
import pytest

from patchwork.cve.cache import SQLiteCache
from patchwork.cve.enrichment import EPSSClient, KEVClient
from patchwork.cve.nvd import NVDClient
from tests.fakes import RecordingTransport, no_sleep

FIXTURES = Path(__file__).parent.parent / "fixtures"


def fixture_response(name: str) -> httpx.Response:
    return httpx.Response(200, content=(FIXTURES / name).read_bytes())


@pytest.mark.asyncio
async def test_public_clients_parse_and_cache_responses(tmp_path) -> None:
    cache = SQLiteCache(tmp_path / "cache.sqlite3")
    nvd_transport = RecordingTransport(lambda request: fixture_response("nvd/nginx.json"))
    kev_transport = RecordingTransport(lambda request: fixture_response("kev.json"))
    epss_transport = RecordingTransport(lambda request: fixture_response("epss.json"))
    nvd = NVDClient(cache, transport=nvd_transport, sleeper=no_sleep)
    kev = KEVClient(cache, transport=kev_transport, sleeper=no_sleep)
    epss = EPSSClient(cache, transport=epss_transport, sleeper=no_sleep)

    vulnerabilities = await nvd.vulnerabilities("cpe:2.3:a:f5:nginx:*")
    cached = await nvd.vulnerabilities("cpe:2.3:a:f5:nginx:*")
    exploited = await kev.known_exploited()
    scores = await epss.scores(frozenset({"CVE-2026-0001"}))

    assert vulnerabilities[0].id == "CVE-2026-0001"
    assert vulnerabilities[0].description == "Synthetic nginx test vulnerability"
    assert vulnerabilities[0].cvss == 9.8
    first_match = vulnerabilities[0].configurations[0].children[0].matches[0]
    assert first_match.version_end_excluding == "1.18.1"
    assert cached == vulnerabilities
    assert exploited == frozenset({"CVE-2026-0001"})
    assert scores == {"CVE-2026-0001": 0.75}
    assert len(nvd_transport.requests) == 1
    assert nvd_transport.requests[0].url.params["cpeName"] == "cpe:2.3:a:f5:nginx:*"
    assert "virtualMatchParameter" not in nvd_transport.requests[0].url.params
    assert "apiKey" not in nvd_transport.requests[0].headers
    await nvd.aclose()
    await kev.aclose()
    await epss.aclose()


@pytest.mark.asyncio
async def test_epss_empty_input_does_not_make_a_request(tmp_path) -> None:
    transport = RecordingTransport(lambda request: fixture_response("epss.json"))
    client = EPSSClient(
        SQLiteCache(tmp_path / "cache.sqlite3"), transport=transport, sleeper=no_sleep
    )

    assert await client.scores(frozenset()) == {}
    assert transport.requests == []
    await client.aclose()


@pytest.mark.asyncio
async def test_nvd_api_key_is_sent_but_not_part_of_the_cache_key(tmp_path) -> None:
    transport = RecordingTransport(lambda request: fixture_response("nvd/nginx.json"))
    client = NVDClient(
        SQLiteCache(tmp_path / "cache.sqlite3"),
        api_key="test-secret",
        transport=transport,
        sleeper=no_sleep,
    )

    await client.vulnerabilities("cpe:2.3:a:f5:nginx:*")

    assert transport.requests[0].headers["apiKey"] == "test-secret"
    assert "test-secret" not in repr(transport.requests[0].url)
    await client.aclose()


@pytest.mark.asyncio
async def test_non_200_public_response_is_an_error(tmp_path) -> None:
    transport = RecordingTransport(lambda request: httpx.Response(503))
    client = KEVClient(
        SQLiteCache(tmp_path / "cache.sqlite3"), transport=transport, sleeper=no_sleep
    )

    with pytest.raises(httpx.HTTPError, match="503"):
        await client.known_exploited()
    await client.aclose()


def test_nvd_fixture_is_valid_json() -> None:
    assert json.loads((FIXTURES / "nvd/nginx.json").read_text())


@pytest.mark.asyncio
async def test_epss_batches_more_than_one_hundred_cves(tmp_path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        requested = request.url.params["cve"].split(",")
        return httpx.Response(
            200,
            json={"data": [{"cve": cve_id, "epss": "0.1"} for cve_id in requested]},
        )

    transport = RecordingTransport(handler)
    client = EPSSClient(
        SQLiteCache(tmp_path / "cache.sqlite3"), transport=transport, sleeper=no_sleep
    )
    cve_ids = frozenset(f"CVE-2026-{number:04d}" for number in range(101))

    scores = await client.scores(cve_ids)

    assert len(scores) == 101
    assert len(transport.requests) == 2
    assert len(transport.requests[0].url.params["cve"].split(",")) == 100
    assert len(transport.requests[1].url.params["cve"].split(",")) == 1
    await client.aclose()


def epss_client(tmp_path, data: list[dict]) -> EPSSClient:
    transport = RecordingTransport(lambda request: httpx.Response(200, json={"data": data}))
    return EPSSClient(
        SQLiteCache(tmp_path / "cache.sqlite3"), transport=transport, sleeper=no_sleep
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "raw",
    [
        "nan",
        "NaN",
        "inf",
        "-inf",
        "Infinity",
        "1e999",
        "-0.1",
        "-0.5",
        "1.5",
        "3",
        "1.000001",
        "abc",
        "",
    ],
)
async def test_epss_ignores_a_value_that_is_not_a_probability_for_that_cve_only(
    tmp_path, raw: str
) -> None:
    client = epss_client(
        tmp_path,
        [
            {"cve": "CVE-2026-0001", "epss": raw},
            {"cve": "CVE-2026-0002", "epss": "0.25"},
        ],
    )

    scores = await client.scores(frozenset({"CVE-2026-0001", "CVE-2026-0002"}))

    assert scores == {"CVE-2026-0002": 0.25}
    await client.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("raw", "expected"),
    [("0", 0.0), ("1", 1.0), ("0.000000000", 0.0), ("1.000000000", 1.0), ("0.477090000", 0.47709)],
)
async def test_epss_accepts_the_inclusive_bounds_of_a_probability(
    tmp_path, raw: str, expected: float
) -> None:
    client = epss_client(tmp_path, [{"cve": "CVE-2026-0001", "epss": raw}])

    assert await client.scores(frozenset({"CVE-2026-0001"})) == {"CVE-2026-0001": expected}
    await client.aclose()
