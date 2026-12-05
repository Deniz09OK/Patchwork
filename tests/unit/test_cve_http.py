from datetime import UTC, datetime

import httpx
import pytest

from patchwork.cve import http as http_module
from patchwork.cve.cache import SQLiteCache
from patchwork.cve.enrichment import EPSSClient, KEVClient
from patchwork.cve.errors import PublicDataError
from patchwork.cve.http import parse_retry_after
from patchwork.cve.nvd import NVDClient
from tests.fakes import RecordingSleeper, RecordingTransport

KEV_BODY = {"vulnerabilities": [{"cveID": "CVE-2026-0001"}]}
DAY = 86_400


def scripted(*steps: httpx.Response | Exception) -> RecordingTransport:
    """Rejoue les étapes dans l'ordre ; la dernière se répète."""
    remaining = list(steps)

    def handler(request: httpx.Request) -> httpx.Response:
        step = remaining.pop(0) if len(remaining) > 1 else remaining[0]
        if isinstance(step, Exception):
            raise step
        return step

    return RecordingTransport(handler)


def ok() -> httpx.Response:
    return httpx.Response(200, json=KEV_BODY)


def kev_client(
    tmp_path,
    transport: RecordingTransport,
    sleeper: RecordingSleeper,
    **options,
) -> KEVClient:
    return KEVClient(
        SQLiteCache(tmp_path / "cache.sqlite3"),
        transport=transport,
        sleeper=sleeper,
        jitter=lambda: 1.0,
        **options,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [429, 500, 502, 503, 504])
async def test_transient_status_is_retried_until_success(tmp_path, status: int) -> None:
    transport = scripted(httpx.Response(status), ok())
    sleeper = RecordingSleeper()
    client = kev_client(tmp_path, transport, sleeper)

    assert await client.known_exploited() == frozenset({"CVE-2026-0001"})

    assert len(transport.requests) == 2
    assert sleeper.delays == [1.0]
    await client.aclose()


@pytest.mark.asyncio
async def test_backoff_grows_exponentially_with_jitter_inside_the_documented_range(
    tmp_path,
) -> None:
    transport = scripted(httpx.Response(500), httpx.Response(502), httpx.Response(503), ok())
    full = RecordingSleeper()
    client = kev_client(tmp_path, transport, full)
    await client.known_exploited()
    await client.aclose()

    low_transport = scripted(httpx.Response(500), httpx.Response(502), httpx.Response(503), ok())
    low = RecordingSleeper()
    low_client = KEVClient(
        SQLiteCache(tmp_path / "other.sqlite3"),
        transport=low_transport,
        sleeper=low,
        jitter=lambda: 0.0,
    )
    await low_client.known_exploited()
    await low_client.aclose()

    assert full.delays == [1.0, 2.0, 4.0]
    assert low.delays == [0.5, 1.0, 2.0]


@pytest.mark.asyncio
async def test_retry_after_in_seconds_is_respected(tmp_path) -> None:
    transport = scripted(httpx.Response(429, headers={"Retry-After": "7"}), ok())
    sleeper = RecordingSleeper()
    client = kev_client(tmp_path, transport, sleeper)

    await client.known_exploited()

    assert sleeper.delays == [7.0]
    await client.aclose()


@pytest.mark.asyncio
async def test_retry_after_never_shortens_the_exponential_backoff(tmp_path) -> None:
    transport = scripted(httpx.Response(503, headers={"Retry-After": "0"}), ok())
    sleeper = RecordingSleeper()
    client = kev_client(tmp_path, transport, sleeper)

    await client.known_exploited()

    assert sleeper.delays == [1.0]
    await client.aclose()


@pytest.mark.asyncio
async def test_retry_after_above_the_ceiling_stops_instead_of_waiting(tmp_path) -> None:
    transport = scripted(httpx.Response(429, headers={"Retry-After": "120"}), ok())
    sleeper = RecordingSleeper()
    client = kev_client(tmp_path, transport, sleeper)

    with pytest.raises(PublicDataError, match="429"):
        await client.known_exploited()

    assert len(transport.requests) == 1
    assert sleeper.delays == []
    await client.aclose()


@pytest.mark.asyncio
async def test_invalid_retry_after_falls_back_to_backoff(tmp_path) -> None:
    transport = scripted(httpx.Response(429, headers={"Retry-After": "bientot"}), ok())
    sleeper = RecordingSleeper()
    client = kev_client(tmp_path, transport, sleeper)

    await client.known_exploited()

    assert sleeper.delays == [1.0]
    await client.aclose()


def test_parse_retry_after_accepts_seconds_and_http_dates() -> None:
    now = datetime(2026, 12, 5, 12, 0, 0, tzinfo=UTC)

    assert parse_retry_after("12") == 12.0
    assert parse_retry_after(" 0 ") == 0.0
    assert parse_retry_after("Sat, 05 Dec 2026 12:00:30 GMT", now=lambda: now) == 30.0
    assert parse_retry_after("Sat, 05 Dec 2026 11:00:00 GMT", now=lambda: now) == 0.0
    assert parse_retry_after("-5") is None
    assert parse_retry_after("n'importe quoi") is None
    assert parse_retry_after(None) is None


@pytest.mark.asyncio
async def test_attempts_and_delays_are_bounded(tmp_path) -> None:
    transport = scripted(httpx.Response(503))
    sleeper = RecordingSleeper()
    client = kev_client(tmp_path, transport, sleeper)

    with pytest.raises(PublicDataError, match="503"):
        await client.known_exploited()

    assert len(transport.requests) == http_module.MAX_ATTEMPTS == 4
    assert len(sleeper.delays) == http_module.MAX_ATTEMPTS - 1
    assert all(delay <= http_module.MAX_DELAY_SECONDS for delay in sleeper.delays)
    assert client._retry_delay(50, None) <= http_module.MAX_DELAY_SECONDS
    assert client._retry_delay(1, 30.0) == 30.0
    await client.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 401, 403, 404, 410])
async def test_definitive_client_errors_are_not_retried(tmp_path, status: int) -> None:
    transport = scripted(httpx.Response(status), ok())
    sleeper = RecordingSleeper()
    client = kev_client(tmp_path, transport, sleeper)

    with pytest.raises(PublicDataError, match=str(status)):
        await client.known_exploited()

    assert len(transport.requests) == 1
    assert sleeper.delays == []
    await client.aclose()


@pytest.mark.asyncio
async def test_redirects_are_not_followed_nor_retried(tmp_path) -> None:
    transport = scripted(httpx.Response(302, headers={"Location": "http://127.0.0.1/"}), ok())
    client = kev_client(tmp_path, transport, RecordingSleeper())

    with pytest.raises(PublicDataError, match="302"):
        await client.known_exploited()

    assert len(transport.requests) == 1
    await client.aclose()


@pytest.mark.asyncio
async def test_connection_errors_are_retried_then_reported(tmp_path) -> None:
    recovering = scripted(httpx.ConnectError("réseau coupé"), ok())
    sleeper = RecordingSleeper()
    client = kev_client(tmp_path, recovering, sleeper)
    assert await client.known_exploited() == frozenset({"CVE-2026-0001"})
    assert sleeper.delays == [1.0]
    await client.aclose()

    broken = scripted(httpx.ReadTimeout("trop lent"))
    other_sleeper = RecordingSleeper()
    failing = KEVClient(
        SQLiteCache(tmp_path / "other.sqlite3"),
        transport=broken,
        sleeper=other_sleeper,
        jitter=lambda: 1.0,
    )
    with pytest.raises(PublicDataError, match="injoignable"):
        await failing.known_exploited()
    assert len(broken.requests) == http_module.MAX_ATTEMPTS
    await failing.aclose()


@pytest.mark.asyncio
async def test_failures_are_never_cached(tmp_path) -> None:
    cache = SQLiteCache(tmp_path / "cache.sqlite3")
    transport = scripted(
        httpx.Response(503), httpx.Response(503), httpx.Response(503), httpx.Response(503)
    )
    client = KEVClient(cache, transport=transport, sleeper=RecordingSleeper())
    with pytest.raises(PublicDataError):
        await client.known_exploited()
    await client.aclose()

    assert (
        cache.get_entry("kev", "/sites/default/files/feeds/known_exploited_vulnerabilities.json")
        is None
    )


@pytest.mark.asyncio
async def test_a_source_that_exhausted_its_attempts_is_not_hammered_again(tmp_path) -> None:
    transport = scripted(httpx.Response(429))
    sleeper = RecordingSleeper()
    client = kev_client(tmp_path, transport, sleeper)

    for _ in range(3):
        with pytest.raises(PublicDataError):
            await client.known_exploited()

    assert len(transport.requests) == http_module.MAX_ATTEMPTS
    await client.aclose()


@pytest.mark.asyncio
async def test_invalid_json_is_an_error_and_is_not_cached(tmp_path) -> None:
    transport = scripted(httpx.Response(200, content=b"<html>proxy captif</html>"))
    client = kev_client(tmp_path, transport, RecordingSleeper())

    with pytest.raises(PublicDataError, match="JSON"):
        await client.known_exploited()

    assert (
        client.cache.get_entry(
            "kev", "/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        )
        is None
    )
    await client.aclose()


@pytest.mark.asyncio
async def test_nvd_without_api_key_is_spaced_to_five_requests_per_thirty_seconds(tmp_path) -> None:
    transport = scripted(httpx.Response(200, json={"vulnerabilities": []}))
    sleeper = RecordingSleeper()
    client = NVDClient(
        SQLiteCache(tmp_path / "cache.sqlite3"),
        transport=transport,
        sleeper=sleeper,
        clock=lambda: 100.0,
    )

    for number in range(3):
        await client.vulnerabilities(f"cpe:2.3:a:f5:nginx:1.18.{number}:*:*:*:*:*:*:*")

    assert len(transport.requests) == 3
    assert sleeper.delays == [6.0, 12.0]
    await client.aclose()


@pytest.mark.asyncio
async def test_nvd_with_api_key_uses_the_faster_documented_rate(tmp_path) -> None:
    transport = scripted(httpx.Response(200, json={"vulnerabilities": []}))
    sleeper = RecordingSleeper()
    client = NVDClient(
        SQLiteCache(tmp_path / "cache.sqlite3"),
        api_key="cle-de-test",
        transport=transport,
        sleeper=sleeper,
        clock=lambda: 100.0,
    )

    for number in range(3):
        await client.vulnerabilities(f"cpe:2.3:a:f5:nginx:1.18.{number}:*:*:*:*:*:*:*")

    assert sleeper.delays == [pytest.approx(0.6), pytest.approx(1.2)]
    await client.aclose()


@pytest.mark.asyncio
async def test_cached_responses_do_not_consume_the_rate_budget(tmp_path) -> None:
    transport = scripted(httpx.Response(200, json={"vulnerabilities": []}))
    sleeper = RecordingSleeper()
    client = NVDClient(
        SQLiteCache(tmp_path / "cache.sqlite3"),
        transport=transport,
        sleeper=sleeper,
        clock=lambda: 100.0,
    )

    for _ in range(3):
        await client.vulnerabilities("cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*")

    assert len(transport.requests) == 1
    assert sleeper.delays == []
    await client.aclose()


@pytest.mark.asyncio
async def test_retries_also_respect_the_rate_limit(tmp_path) -> None:
    transport = scripted(httpx.Response(429), httpx.Response(200, json={"vulnerabilities": []}))
    sleeper = RecordingSleeper()
    client = NVDClient(
        SQLiteCache(tmp_path / "cache.sqlite3"),
        transport=transport,
        sleeper=sleeper,
        jitter=lambda: 1.0,
        clock=lambda: 100.0,
    )

    await client.vulnerabilities("cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*")

    assert len(transport.requests) == 2
    assert sleeper.delays == [1.0, 6.0]
    await client.aclose()


@pytest.mark.asyncio
async def test_epss_batches_are_spaced(tmp_path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        ids = request.url.params["cve"].split(",")
        return httpx.Response(200, json={"data": [{"cve": i, "epss": "0.1"} for i in ids]})

    sleeper = RecordingSleeper()
    client = EPSSClient(
        SQLiteCache(tmp_path / "cache.sqlite3"),
        transport=RecordingTransport(handler),
        sleeper=sleeper,
        clock=lambda: 100.0,
    )

    await client.scores(frozenset(f"CVE-2026-{n:04d}" for n in range(201)))

    assert sleeper.delays == [1.0, 2.0]
    await client.aclose()


# --- Cache périmé -------------------------------------------------------------------------


def aged_cache(tmp_path) -> tuple[SQLiteCache, list[float]]:
    now = [1_000_000.0]
    return SQLiteCache(tmp_path / "cache.sqlite3", clock=lambda: now[0]), now


@pytest.mark.asyncio
async def test_fresh_cache_is_served_offline_without_any_request(tmp_path) -> None:
    cache, now = aged_cache(tmp_path)
    first = KEVClient(cache, transport=scripted(ok()), sleeper=RecordingSleeper())
    await first.known_exploited()
    await first.aclose()

    now[0] += DAY - 1
    offline = scripted(httpx.ConnectError("hors ligne"))
    client = KEVClient(cache, transport=offline, sleeper=RecordingSleeper())

    assert await client.known_exploited() == frozenset({"CVE-2026-0001"})
    assert offline.requests == []
    assert client.stale_since is None
    await client.aclose()


@pytest.mark.asyncio
async def test_stale_cache_is_ignored_by_default_when_the_source_is_down(tmp_path) -> None:
    cache, now = aged_cache(tmp_path)
    first = KEVClient(cache, transport=scripted(ok()), sleeper=RecordingSleeper())
    await first.known_exploited()
    await first.aclose()

    now[0] += DAY + 1
    client = KEVClient(cache, transport=scripted(httpx.Response(503)), sleeper=RecordingSleeper())

    with pytest.raises(PublicDataError, match="503"):
        await client.known_exploited()
    assert client.stale_since is None
    await client.aclose()


@pytest.mark.asyncio
async def test_stale_cache_is_used_and_flagged_only_when_explicitly_allowed(tmp_path) -> None:
    cache, now = aged_cache(tmp_path)
    first = KEVClient(cache, transport=scripted(ok()), sleeper=RecordingSleeper())
    await first.known_exploited()
    await first.aclose()
    fetched_at = now[0]

    now[0] += 3 * DAY
    client = KEVClient(
        cache,
        transport=scripted(httpx.ConnectError("hors ligne")),
        sleeper=RecordingSleeper(),
        allow_stale=True,
    )

    assert await client.known_exploited() == frozenset({"CVE-2026-0001"})
    assert client.stale_since == fetched_at
    await client.aclose()


@pytest.mark.asyncio
async def test_fresh_data_wins_over_stale_data_even_when_stale_is_allowed(tmp_path) -> None:
    cache, now = aged_cache(tmp_path)
    old = KEVClient(cache, transport=scripted(ok()), sleeper=RecordingSleeper())
    await old.known_exploited()
    await old.aclose()

    now[0] += 3 * DAY
    new_body = {"vulnerabilities": [{"cveID": "CVE-2026-9999"}]}
    client = KEVClient(
        cache,
        transport=scripted(httpx.Response(200, json=new_body)),
        sleeper=RecordingSleeper(),
        allow_stale=True,
    )

    assert await client.known_exploited() == frozenset({"CVE-2026-9999"})
    assert client.stale_since is None
    await client.aclose()


@pytest.mark.asyncio
async def test_no_data_at_all_is_an_error_even_when_stale_is_allowed(tmp_path) -> None:
    client = KEVClient(
        SQLiteCache(tmp_path / "cache.sqlite3"),
        transport=scripted(httpx.ConnectError("hors ligne")),
        sleeper=RecordingSleeper(),
        allow_stale=True,
    )

    with pytest.raises(PublicDataError, match="injoignable"):
        await client.known_exploited()
    assert client.stale_since is None
    await client.aclose()


@pytest.mark.asyncio
async def test_stale_since_keeps_the_oldest_stale_entry(tmp_path) -> None:
    cache, now = aged_cache(tmp_path)
    seeding = NVDClient(
        cache,
        transport=scripted(httpx.Response(200, json={"vulnerabilities": []})),
        sleeper=RecordingSleeper(),
    )
    await seeding.vulnerabilities("cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*")
    oldest = now[0]
    now[0] += 10
    await seeding.vulnerabilities("cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*")
    await seeding.aclose()

    now[0] += 5 * DAY
    client = NVDClient(
        cache,
        transport=scripted(httpx.ConnectError("hors ligne")),
        sleeper=RecordingSleeper(),
        allow_stale=True,
    )
    await client.vulnerabilities("cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*")
    await client.vulnerabilities("cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*")

    assert client.stale_since == oldest
    await client.aclose()
