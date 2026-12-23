"""Pagination NVD : toutes les pages, ou un résultat explicitement incomplet, jamais un silence."""

import httpx
import pytest

from patchwork.cve.cache import SQLiteCache
from patchwork.cve.enrichment import EPSSClient, KEVClient
from patchwork.cve.errors import IncompleteDataError, PublicDataError
from patchwork.cve.nvd import MAX_PAGES, NVDClient
from patchwork.cve.service import CVEService
from patchwork.models import Component, Confidence
from tests.fakes import RecordingSleeper, RecordingTransport, no_sleep, nvd_page

NGINX_CPE = "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"
NGINX = Component("nginx", "1.18.0", (), Confidence.PROBABLE)
PHP = Component("php", "7.4.3", (), Confidence.PROBABLE)


def cve(number: int) -> dict:
    return {"cve": {"id": f"CVE-2026-{number:04d}"}}


def paged(total: int, per_page: int):
    """Serveur NVD simulé : ``total`` CVE servies par pages de ``per_page`` selon startIndex."""

    def handler(request: httpx.Request) -> httpx.Response:
        start = int(request.url.params.get("startIndex", "0"))
        items = [cve(number) for number in range(start, min(start + per_page, total))]
        return httpx.Response(200, json=nvd_page(items, start=start, total=total))

    return handler


def client_for(tmp_path, handler):
    transport = RecordingTransport(handler)
    cache = SQLiteCache(tmp_path / "cache.sqlite3")
    client = NVDClient(cache, transport=transport, sleeper=no_sleep)
    return client, transport, cache


@pytest.mark.asyncio
async def test_every_page_is_requested_and_merged_in_order(tmp_path) -> None:
    sleeper = RecordingSleeper()
    transport = RecordingTransport(paged(total=5, per_page=2))
    client = NVDClient(
        SQLiteCache(tmp_path / "cache.sqlite3"),
        transport=transport,
        sleeper=sleeper,
        clock=lambda: 100.0,
    )

    result = await client.vulnerabilities(NGINX_CPE)

    assert [item.id for item in result] == [f"CVE-2026-{n:04d}" for n in range(5)]
    assert [request.url.params.get("startIndex") for request in transport.requests] == [
        None,
        "2",
        "4",
    ]
    assert {request.url.params["cpeName"] for request in transport.requests} == {NGINX_CPE}
    # L'espacement NVD s'applique à chaque page, pas seulement à la première.
    assert sleeper.delays == [6.0, 12.0]
    await client.aclose()


@pytest.mark.asyncio
async def test_each_page_is_cached_under_its_own_key(tmp_path) -> None:
    client, transport, _ = client_for(tmp_path, paged(total=5, per_page=2))

    first = await client.vulnerabilities(NGINX_CPE)
    again = await client.vulnerabilities(NGINX_CPE)

    assert again == first
    assert len(transport.requests) == 3  # la seconde lecture ne sort pas du cache
    await client.aclose()


@pytest.mark.asyncio
async def test_a_single_page_result_makes_a_single_request(tmp_path) -> None:
    client, transport, _ = client_for(tmp_path, paged(total=3, per_page=2000))

    assert len(await client.vulnerabilities(NGINX_CPE)) == 3
    assert len(transport.requests) == 1
    assert "startIndex" not in transport.requests[0].url.params
    await client.aclose()


@pytest.mark.asyncio
async def test_no_result_at_all_is_a_complete_empty_answer(tmp_path) -> None:
    client, transport, _ = client_for(tmp_path, paged(total=0, per_page=2000))

    assert await client.vulnerabilities(NGINX_CPE) == ()
    assert len(transport.requests) == 1
    await client.aclose()


@pytest.mark.asyncio
async def test_an_empty_page_while_results_are_missing_is_reported_and_not_cached(tmp_path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        start = int(request.url.params.get("startIndex", "0"))
        items = [cve(0), cve(1)] if start == 0 else []
        return httpx.Response(200, json=nvd_page(items, start=start, total=5))

    client, transport, _ = client_for(tmp_path, handler)

    with pytest.raises(IncompleteDataError, match="nvd: incomplete result") as error:
        await client.vulnerabilities(NGINX_CPE)
    assert isinstance(error.value, PublicDataError)
    assert error.value.source == "nvd"
    assert len(transport.requests) == 2

    # La page incohérente n'est pas conservée : une relance la redemande (la page 1 vient du cache).
    with pytest.raises(IncompleteDataError):
        await client.vulnerabilities(NGINX_CPE)
    assert len(transport.requests) == 3
    await client.aclose()


@pytest.mark.asyncio
async def test_reaching_the_page_limit_is_reported_as_incomplete(tmp_path) -> None:
    client, transport, _ = client_for(tmp_path, paged(total=MAX_PAGES * 2 + 1, per_page=2))

    with pytest.raises(IncompleteDataError, match=rf"limit of {MAX_PAGES} pages reached"):
        await client.vulnerabilities(NGINX_CPE)

    assert len(transport.requests) == MAX_PAGES  # on s'arrête, on ne demande pas la suivante
    await client.aclose()


@pytest.mark.asyncio
async def test_a_result_that_ends_exactly_on_the_last_allowed_page_is_complete(tmp_path) -> None:
    client, transport, _ = client_for(tmp_path, paged(total=MAX_PAGES * 2, per_page=2))

    assert len(await client.vulnerabilities(NGINX_CPE)) == MAX_PAGES * 2
    assert len(transport.requests) == MAX_PAGES
    await client.aclose()


@pytest.mark.asyncio
async def test_total_results_changing_between_pages_is_reported(tmp_path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        start = int(request.url.params.get("startIndex", "0"))
        total = 4 if start == 0 else 5
        items = [cve(start), cve(start + 1)]
        return httpx.Response(200, json=nvd_page(items, start=start, total=total))

    client, _, _ = client_for(tmp_path, handler)

    with pytest.raises(IncompleteDataError, match="totalResults changed during pagination"):
        await client.vulnerabilities(NGINX_CPE)
    await client.aclose()


BAD_ENVELOPES = {
    "totalResults négatif": {"totalResults": -1},
    "totalResults absent": {"totalResults": None},
    "totalResults texte": {"totalResults": "2"},
    "totalResults booléen": {"totalResults": True},
    "totalResults décimal": {"totalResults": 2.0},
    "startIndex ignoré par le serveur": {"startIndex": 7},
    "startIndex absent": {"startIndex": None},
    "resultsPerPage différent du contenu": {"resultsPerPage": 9},
    "resultsPerPage absent": {"resultsPerPage": None},
    "plus de résultats que totalResults": {"totalResults": 1},
    "vulnerabilities absent": {"vulnerabilities": None},
    "vulnerabilities pas une liste": {"vulnerabilities": {"cve": {}}},
}


@pytest.mark.asyncio
@pytest.mark.parametrize("change", BAD_ENVELOPES.values(), ids=BAD_ENVELOPES.keys())
async def test_an_inconsistent_pagination_envelope_is_reported_and_not_cached(
    tmp_path, change: dict
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = nvd_page([cve(0), cve(1)])
        for name, value in change.items():
            if value is None:
                body.pop(name)
            else:
                body[name] = value
        return httpx.Response(200, json=body)

    client, transport, _ = client_for(tmp_path, handler)

    for _ in range(2):
        with pytest.raises(IncompleteDataError):
            await client.vulnerabilities(NGINX_CPE)

    assert len(transport.requests) == 2  # rien n'a été mis en cache
    await client.aclose()


# --- Dans le service : composant non évalué, signalé comme incomplet ---------------------------


def service_for(tmp_path, nvd_handler) -> CVEService:
    cache = SQLiteCache(tmp_path / "cache.sqlite3")
    options = {"sleeper": no_sleep}

    def kev(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"vulnerabilities": []})

    def epss(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": []})

    return CVEService(
        NVDClient(cache, transport=RecordingTransport(nvd_handler), **options),
        KEVClient(cache, transport=RecordingTransport(kev), **options),
        EPSSClient(cache, transport=RecordingTransport(epss), **options),
    )


@pytest.mark.asyncio
async def test_an_incomplete_nvd_result_leaves_only_that_component_unassessed(tmp_path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if ":php:" in request.url.params["cpeName"]:
            # Annonce 5 résultats mais renvoie une page vide : incohérent.
            return httpx.Response(200, json=nvd_page([], total=5))
        return httpx.Response(200, json=nvd_page([]))

    assessment = await service_for(tmp_path, handler).assess([NGINX, PHP])

    assert assessment.assessed == (NGINX,)
    assert assessment.unassessed == (PHP,)
    assert assessment.incomplete == (PHP,)
    assert not assessment.complete


@pytest.mark.asyncio
async def test_an_unreachable_nvd_is_unassessed_but_not_marked_incomplete(tmp_path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    assessment = await service_for(tmp_path, handler).assess([NGINX])

    assert assessment.unassessed == (NGINX,)
    assert assessment.incomplete == ()
