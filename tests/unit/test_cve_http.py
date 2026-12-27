import gzip
import json
import tracemalloc
import zlib
from datetime import UTC, datetime

import httpx
import pytest

from patchwork.cve import http as http_module
from patchwork.cve.cache import SQLiteCache
from patchwork.cve.enrichment import EPSSClient, KEVClient
from patchwork.cve.errors import PublicDataError
from patchwork.cve.http import parse_retry_after
from patchwork.cve.nvd import NVDClient
from tests.fakes import RecordingSleeper, RecordingTransport, nvd_page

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
    with pytest.raises(PublicDataError, match=r"kev is unreachable \(ReadTimeout\)"):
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
    transport = scripted(httpx.Response(200, json=nvd_page([])))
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
    transport = scripted(httpx.Response(200, json=nvd_page([])))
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
    transport = scripted(httpx.Response(200, json=nvd_page([])))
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
    transport = scripted(httpx.Response(429), httpx.Response(200, json=nvd_page([])))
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

    with pytest.raises(PublicDataError, match=r"kev is unreachable \(ConnectError\)"):
        await client.known_exploited()
    assert client.stale_since is None
    await client.aclose()


@pytest.mark.asyncio
async def test_stale_since_keeps_the_oldest_stale_entry(tmp_path) -> None:
    cache, now = aged_cache(tmp_path)
    seeding = NVDClient(
        cache,
        transport=scripted(httpx.Response(200, json=nvd_page([]))),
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


# --- Plafond de taille des réponses ---------------------------------------------------------

CAP = 1_000
KEV_KEY = "/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def oversized() -> bytes:
    """JSON valide d'un octet de plus que le plafond : seule sa taille le rend refusable."""
    prefix = b'{"vulnerabilities": [], "pad": "'
    return prefix + b"a" * (CAP + 1 - len(prefix) - 2) + b'"}'


def endless(consumed: list[int], *, size: int = 100, chunks: int = 10_000):
    """Corps en flux, sans Content-Length : enregistre chaque morceau réellement lu."""

    async def body():
        for index in range(chunks):
            consumed.append(index)
            yield b"x" * size

    return body()


@pytest.mark.asyncio
async def test_a_response_without_content_length_is_cut_as_soon_as_it_exceeds_the_cap(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(KEVClient, "max_response_bytes", CAP)
    consumed: list[int] = []
    transport = scripted(httpx.Response(200, content=endless(consumed)))
    cache = SQLiteCache(tmp_path / "cache.sqlite3")
    client = KEVClient(cache, transport=transport, sleeper=RecordingSleeper())

    with pytest.raises(PublicDataError, match=r"kev.*too large.*1000 bytes") as error:
        await client.known_exploited()

    assert error.value.source == "kev"
    # 10 morceaux de 100 octets atteignent le plafond, le 11e le dépasse : on s'arrête là.
    assert 11 <= len(consumed) < 20
    assert len(transport.requests) == 1  # ni réessai ni nouvelle tentative
    assert cache.get_entry("kev", KEV_KEY) is None
    await client.aclose()


@pytest.mark.asyncio
async def test_a_content_length_above_the_cap_is_refused_before_reading_the_body(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(KEVClient, "max_response_bytes", CAP)
    consumed: list[int] = []
    announced = httpx.Response(
        200, headers={"Content-Length": str(CAP + 1)}, content=endless(consumed)
    )
    transport = scripted(announced)
    cache = SQLiteCache(tmp_path / "cache.sqlite3")
    client = KEVClient(cache, transport=transport, sleeper=RecordingSleeper())

    with pytest.raises(PublicDataError, match=r"kev.*1001 bytes.*1000 bytes"):
        await client.known_exploited()

    assert consumed == []  # aucun octet du corps n'a été lu
    assert len(transport.requests) == 1
    assert cache.get_entry("kev", KEV_KEY) is None
    await client.aclose()


@pytest.mark.asyncio
async def test_a_response_exactly_at_the_cap_is_accepted(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(KEVClient, "max_response_bytes", CAP)
    prefix = b'{"vulnerabilities": [{"cveID": "CVE-2026-0001"}], "pad": "'
    body = prefix + b"a" * (CAP - len(prefix) - 2) + b'"}'
    assert len(body) == CAP
    client = kev_client(tmp_path, scripted(httpx.Response(200, content=body)), RecordingSleeper())

    assert await client.known_exploited() == frozenset({"CVE-2026-0001"})
    await client.aclose()


@pytest.mark.asyncio
async def test_the_cap_applies_to_the_decompressed_size(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(KEVClient, "max_response_bytes", CAP)
    bomb = gzip.compress(b'{"vulnerabilities": [], "pad": "' + b"a" * 5_000 + b'"}')
    assert len(bomb) < CAP  # petit sur le réseau, au-dessus du plafond une fois décompressé
    response = httpx.Response(200, headers={"Content-Encoding": "gzip"}, content=bomb)
    client = kev_client(tmp_path, scripted(response), RecordingSleeper())

    with pytest.raises(PublicDataError, match="returned a response that is too large"):
        await client.known_exploited()
    await client.aclose()


@pytest.mark.asyncio
async def test_a_large_body_is_decompressed_within_the_cap(tmp_path) -> None:
    body = gzip.compress(b" " * 64 * 1024 * 1024)

    async def stream():
        yield body

    response = httpx.Response(200, headers={"Content-Encoding": "gzip"}, content=stream())
    client = kev_client(tmp_path, scripted(response), RecordingSleeper())

    tracemalloc.start()
    try:
        with pytest.raises(PublicDataError, match="returned a response that is too large"):
            await client.known_exploited()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    await client.aclose()

    assert peak < 4 * KEVClient.max_response_bytes  # 32 MiB


@pytest.mark.asyncio
async def test_a_body_that_is_compressed_twice_is_refused_without_another_attempt(tmp_path) -> None:
    body = gzip.compress(gzip.compress(json.dumps(KEV_BODY).encode()))

    async def stream():
        yield body

    transport = RecordingTransport(
        lambda request: httpx.Response(
            200, headers={"Content-Encoding": "gzip, gzip"}, content=stream()
        )
    )
    cache = SQLiteCache(tmp_path / "cache.sqlite3")
    client = KEVClient(cache, transport=transport, sleeper=RecordingSleeper())

    with pytest.raises(PublicDataError, match="kev returned a body that is compressed more than"):
        await client.known_exploited()
    await client.aclose()

    assert len(transport.requests) == 1
    assert transport.requests[0].headers["Accept-Encoding"] == "gzip, deflate"
    assert cache.get_entry("kev", KEV_KEY) is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("encoding", "encode", "message"),
    [
        ("br", bytes, "compressed with br, which Patchwork does not read"),
        # The JSON is whole, only the checksum is missing: it may be damaged.
        ("gzip", lambda data: gzip.compress(data)[:-8], r"an unreadable body \(DecodingError\)"),
    ],
    ids=["br", "cut"],
)
async def test_a_body_that_cannot_be_read_whole_is_refused_without_another_attempt(
    tmp_path, encoding, encode, message
) -> None:
    async def stream():
        yield encode(json.dumps(KEV_BODY).encode())

    transport = RecordingTransport(
        lambda request: httpx.Response(
            200, headers={"Content-Encoding": encoding}, content=stream()
        )
    )
    cache = SQLiteCache(tmp_path / "cache.sqlite3")
    client = KEVClient(cache, transport=transport, sleeper=RecordingSleeper())

    with pytest.raises(PublicDataError, match=message) as error:
        await client.known_exploited()
    await client.aclose()

    assert error.value.source == "kev" and len(transport.requests) == 1
    assert cache.get_entry("kev", KEV_KEY) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("encoding", ["gzip", "deflate"])
async def test_a_compressed_body_is_read(tmp_path, encoding: str) -> None:
    body = json.dumps(KEV_BODY).encode()
    compressed = gzip.compress(body) if encoding == "gzip" else zlib.compress(body)
    response = httpx.Response(200, headers={"Content-Encoding": encoding}, content=compressed)
    client = kev_client(tmp_path, scripted(response), RecordingSleeper())

    assert await client.known_exploited() == frozenset({"CVE-2026-0001"})
    await client.aclose()


@pytest.mark.asyncio
async def test_an_oversized_response_falls_back_to_stale_data_like_a_network_error(
    tmp_path, monkeypatch
) -> None:
    cache, now = aged_cache(tmp_path)
    first = KEVClient(cache, transport=scripted(ok()), sleeper=RecordingSleeper())
    await first.known_exploited()
    await first.aclose()
    fetched_at = now[0]

    now[0] += 3 * DAY
    monkeypatch.setattr(KEVClient, "max_response_bytes", CAP)
    big = httpx.Response(200, content=oversized())
    client = KEVClient(cache, transport=scripted(big), sleeper=RecordingSleeper(), allow_stale=True)

    assert await client.known_exploited() == frozenset({"CVE-2026-0001"})
    assert client.stale_since == fetched_at
    await client.aclose()


@pytest.mark.asyncio
async def test_an_oversized_response_is_an_error_when_stale_data_is_not_allowed(
    tmp_path, monkeypatch
) -> None:
    cache, now = aged_cache(tmp_path)
    first = KEVClient(cache, transport=scripted(ok()), sleeper=RecordingSleeper())
    await first.known_exploited()
    await first.aclose()

    now[0] += 3 * DAY
    monkeypatch.setattr(KEVClient, "max_response_bytes", CAP)
    big = httpx.Response(200, content=oversized())
    client = KEVClient(cache, transport=scripted(big), sleeper=RecordingSleeper())

    with pytest.raises(PublicDataError, match="returned a response that is too large"):
        await client.known_exploited()
    assert client.stale_since is None
    await client.aclose()


@pytest.mark.asyncio
async def test_an_oversized_response_neither_retries_nor_blocks_the_source(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(NVDClient, "max_response_bytes", CAP)

    def handler(request: httpx.Request) -> httpx.Response:
        if ":nginx:" in request.url.params["cpeName"]:
            return httpx.Response(200, content=oversized())
        return httpx.Response(200, json=nvd_page([]))

    transport = RecordingTransport(handler)
    sleeper = RecordingSleeper()
    client = NVDClient(
        SQLiteCache(tmp_path / "cache.sqlite3"),
        transport=transport,
        sleeper=sleeper,
        clock=lambda: 100.0,
    )

    with pytest.raises(PublicDataError, match="returned a response that is too large"):
        await client.vulnerabilities("cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*")
    # Une réponse trop grosse est propre à une requête : la source reste utilisable.
    assert await client.vulnerabilities("cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*") == ()

    assert len(transport.requests) == 2
    await client.aclose()


# Tailles mesurées le 2026-12-17 (octets décodés) : flux KEV 1 980 560 (1850 entrées) ; réponse NVD
# typique jusqu'à 2 061 870 (PHP 5.6.0, 225 CVE) ; lot EPSS de 100 CVE 9 312.
MEASURED_SIZES = {NVDClient: 2_061_870, KEVClient: 1_980_560, EPSSClient: 9_312}


@pytest.mark.parametrize("client", MEASURED_SIZES, ids=lambda client: client.source)
def test_each_source_declares_its_own_cap_with_a_comfortable_margin(client) -> None:
    assert "max_response_bytes" in vars(client)
    assert client.max_response_bytes >= 4 * MEASURED_SIZES[client]


# --- Corps compressé illisible -------------------------------------------------------------


def corrupt_gzip() -> httpx.Response:
    """200 annoncé gzip, corps qui n'en est pas : le décodage échoue pendant la lecture en flux."""

    async def body():
        yield b"ceci n'est pas du gzip"

    return httpx.Response(200, headers={"Content-Encoding": "gzip"}, content=body())


@pytest.mark.asyncio
async def test_an_unreadable_compressed_body_is_a_source_error_that_names_the_source(
    tmp_path,
) -> None:
    transport = RecordingTransport(lambda request: corrupt_gzip())
    cache = SQLiteCache(tmp_path / "cache.sqlite3")
    client = KEVClient(cache, transport=transport, sleeper=RecordingSleeper())

    with pytest.raises(
        PublicDataError, match=r"kev returned an unreadable body \(DecodingError\)"
    ) as error:
        await client.known_exploited()

    assert error.value.source == "kev"
    assert len(transport.requests) == 1  # pas de nouvelle tentative
    assert cache.get_entry("kev", KEV_KEY) is None  # jamais mis en cache
    await client.aclose()


@pytest.mark.asyncio
async def test_an_unreadable_compressed_body_neither_retries_nor_blocks_the_source(
    tmp_path,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if ":nginx:" in request.url.params["cpeName"]:
            return corrupt_gzip()
        return httpx.Response(200, json=nvd_page([]))

    transport = RecordingTransport(handler)
    client = NVDClient(
        SQLiteCache(tmp_path / "cache.sqlite3"),
        transport=transport,
        sleeper=RecordingSleeper(),
        clock=lambda: 100.0,
    )

    with pytest.raises(PublicDataError, match="returned an unreadable body"):
        await client.vulnerabilities("cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*")
    # Une réponse illisible est propre à une requête : la source reste utilisable.
    assert await client.vulnerabilities("cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*") == ()

    assert len(transport.requests) == 2
    await client.aclose()


@pytest.mark.asyncio
async def test_an_unreadable_compressed_body_falls_back_to_stale_data_like_a_network_error(
    tmp_path,
) -> None:
    cache, now = aged_cache(tmp_path)
    first = KEVClient(cache, transport=scripted(ok()), sleeper=RecordingSleeper())
    await first.known_exploited()
    await first.aclose()
    fetched_at = now[0]

    now[0] += 3 * DAY
    client = KEVClient(
        cache, transport=scripted(corrupt_gzip()), sleeper=RecordingSleeper(), allow_stale=True
    )

    assert await client.known_exploited() == frozenset({"CVE-2026-0001"})
    assert client.stale_since == fetched_at
    await client.aclose()


@pytest.mark.asyncio
async def test_an_unreadable_compressed_body_is_an_error_when_stale_data_is_not_allowed(
    tmp_path,
) -> None:
    cache, now = aged_cache(tmp_path)
    first = KEVClient(cache, transport=scripted(ok()), sleeper=RecordingSleeper())
    await first.known_exploited()
    await first.aclose()

    now[0] += 3 * DAY
    client = KEVClient(cache, transport=scripted(corrupt_gzip()), sleeper=RecordingSleeper())

    with pytest.raises(PublicDataError, match="returned an unreadable body"):
        await client.known_exploited()
    assert client.stale_since is None
    await client.aclose()


# --- A damaged answer is an unavailable source, never a crash --------------------------------

KEV_KEY = "/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NESTED = {"lists": b"[" * 50_000, "objects": b'{"a":' * 50_000}


@pytest.mark.asyncio
@pytest.mark.parametrize("body", NESTED.values(), ids=NESTED)
async def test_json_nested_without_end_is_an_error_and_is_not_cached(tmp_path, body: bytes) -> None:
    client = kev_client(tmp_path, scripted(httpx.Response(200, content=body)), RecordingSleeper())

    with pytest.raises(PublicDataError, match="kev returned an invalid JSON response"):
        await client.known_exploited()

    assert client.cache.get_entry("kev", KEV_KEY) is None
    await client.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("body", NESTED.values(), ids=NESTED)
async def test_a_cached_answer_nested_without_end_is_asked_again(tmp_path, body: bytes) -> None:
    transport = scripted(ok())
    client = kev_client(tmp_path, transport, RecordingSleeper())
    client.cache.set("kev", KEV_KEY, body.decode())

    assert await client.known_exploited() == frozenset({"CVE-2026-0001"})
    assert len(transport.requests) == 1
    await client.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "headers",
    [
        pytest.param({"Content-Length": "9" * 5000}, id="length of thousands of digits"),
        {"Content-Type": "application/json; charset=hex"},
        {"Content-Type": "application/json; charset=idna"},
        {"Content-Type": "application/json; charset=undefined"},
    ],
    ids=str,
)
async def test_an_unexpected_header_does_not_prevent_the_reading(
    tmp_path, headers: dict[str, str]
) -> None:
    async def body():
        yield json.dumps(KEV_BODY).encode()

    transport = scripted(httpx.Response(200, headers=headers, content=body()))
    client = kev_client(tmp_path, transport, RecordingSleeper())

    assert await client.known_exploited() == frozenset({"CVE-2026-0001"})
    await client.aclose()


@pytest.mark.asyncio
async def test_a_retry_after_with_an_impossible_time_zone_is_ignored(tmp_path) -> None:
    impossible = {"Retry-After": "Sat, 05 Dec 2026 12:00:00 +99999999999999999"}
    sleeper = RecordingSleeper()
    client = kev_client(tmp_path, scripted(httpx.Response(503, headers=impossible), ok()), sleeper)

    assert await client.known_exploited() == frozenset({"CVE-2026-0001"})
    assert sleeper.delays == [1.0]
    await client.aclose()
