"""ActiveProbeClient : catalogue fermé, capacité de preuve, garde-fous (transport factice)."""

import builtins
import gzip
import inspect
import os
import socket
import tempfile
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest

from patchwork.config import ScanLimits
from patchwork.safety.errors import (
    ExpiredProofError,
    InvalidProofError,
    InvalidTargetError,
    NonPublicAddressError,
    ProbesHaltedError,
    RepeatedConnectionError,
    RepeatedThrottleError,
    RequestBudgetError,
    UnknownProbeError,
)
from patchwork.safety.ownership import Origin, OwnershipMethod, OwnershipProof, _grant
from patchwork.safety.probes import (
    MAX_PROBE_REQUESTS,
    PROBE_BODY_LIMIT_BYTES,
    PROBE_PATHS,
    ActiveProbeClient,
    ProbeId,
    ProbeResponse,
)
from tests.fakes import RecordingTransport

T0 = datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)
PUBLIC = "93.184.216.34"
FAST = ScanLimits(requests_per_second=10)


class Clock:
    def __init__(self, moment: datetime = T0) -> None:
        self.moment = moment

    def __call__(self) -> datetime:
        return self.moment


def proof_for(
    origin: str = "https://example.com",
    addresses: tuple[str, ...] = (PUBLIC,),
    method: OwnershipMethod = OwnershipMethod.WELL_KNOWN,
    ttl: timedelta = timedelta(hours=24),
) -> OwnershipProof:
    return _grant(
        Origin.parse(origin),
        method,
        verified_at=T0,
        expires_at=T0 + ttl,
        fingerprint=None if method is OwnershipMethod.LOOPBACK else "0123456789ab",
        pinned_addresses=addresses,
    )


def answering(status: int = 200, body: bytes = b"ok") -> RecordingTransport:
    return RecordingTransport(lambda request: httpx.Response(status, content=body))


async def no_sleep(delay: float) -> None:
    return None


def client_for(
    transport: RecordingTransport,
    proof: OwnershipProof | None = None,
    *,
    clock: Clock | None = None,
    allow_private: bool = False,
    sleeper=no_sleep,
    monotonic=None,
) -> ActiveProbeClient:
    options = {} if monotonic is None else {"monotonic": monotonic}
    return ActiveProbeClient(
        proof or proof_for(),
        allow_private=allow_private,
        limits=FAST,
        transport=transport,
        clock=clock or Clock(),
        sleeper=sleeper,
        **options,
    )


# --- Catalogue fermé ---


def test_the_catalogue_is_exactly_three_fixed_probes() -> None:
    assert {probe.value: PROBE_PATHS[probe] for probe in ProbeId} == {
        "git-head": "/.git/HEAD",
        "server-status": "/server-status",
        "directory-listing": "/",
    }
    assert len(ProbeId) == len(PROBE_PATHS) == 3
    assert all("?" not in path and "#" not in path for path in PROBE_PATHS.values())


def test_the_catalogue_cannot_be_modified() -> None:
    with pytest.raises(TypeError):
        PROBE_PATHS[ProbeId.GIT_HEAD] = "/autre"  # type: ignore[index]
    with pytest.raises(TypeError):
        PROBE_PATHS["x"] = "/x"  # type: ignore[index]


def test_the_public_api_takes_a_probe_id_and_never_a_url_or_a_path() -> None:
    public = {name for name in dir(ActiveProbeClient) if not name.startswith("_")}
    parameters = inspect.signature(ActiveProbeClient.probe).parameters

    assert public == {"probe", "aclose"}
    assert list(parameters) == ["self", "probe_id"]
    assert parameters["probe_id"].annotation is ProbeId
    assert "url" not in inspect.signature(ActiveProbeClient).parameters
    assert "path" not in inspect.signature(ActiveProbeClient).parameters


@pytest.mark.asyncio
@pytest.mark.parametrize("probe", list(ProbeId))
async def test_each_probe_is_one_get_on_its_fixed_path_without_query(probe) -> None:
    transport = answering()

    async with client_for(transport) as client:
        response = await client.probe(probe)

    (request,) = transport.requests
    assert request.method == "GET"
    assert request.url.path == PROBE_PATHS[probe]
    assert request.url.query == b"" and request.url.fragment == ""
    assert request.url.host == PUBLIC  # adresse épinglée
    assert request.headers["host"] == "example.com"
    assert request.content == b""
    assert isinstance(response, ProbeResponse) and response.probe_id is probe
    assert response.status_code == 200 and response.content == b"ok"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "unknown",
    ["git-head", "/.git/HEAD", "/etc/passwd", "https://evil.example/", "", None, 1, b"git-head"],
)
async def test_an_identifier_outside_the_catalogue_is_refused_without_request(unknown) -> None:
    transport = answering()

    async with client_for(transport) as client:
        with pytest.raises(UnknownProbeError):
            await client.probe(unknown)  # type: ignore[arg-type]

    assert transport.requests == []


# --- Capacité de preuve ---


def test_a_fake_capability_is_refused() -> None:
    real = proof_for()
    forged = object.__new__(OwnershipProof)
    for field in ("origin", "method", "verified_at", "expires_at", "fingerprint"):
        object.__setattr__(forged, field, getattr(real, field))
    object.__setattr__(forged, "pinned_addresses", real.pinned_addresses)
    object.__setattr__(forged, "authority", object())

    class Subclass(OwnershipProof):
        pass

    imitation = SimpleNamespace(
        origin=real.origin,
        pinned_addresses=real.pinned_addresses,
        expires_at=real.expires_at,
        authority=real.authority,
    )
    for fake in (forged, imitation, None, "https://example.com", object(), {}):
        with pytest.raises(InvalidProofError):
            ActiveProbeClient(fake, transport=answering())  # type: ignore[arg-type]
    with pytest.raises(PermissionError):
        Subclass(
            origin=real.origin,
            method=real.method,
            verified_at=T0,
            expires_at=real.expires_at,
            fingerprint=real.fingerprint,
            pinned_addresses=real.pinned_addresses,
        )


def test_an_expired_proof_is_refused_at_construction() -> None:
    with pytest.raises(ExpiredProofError):
        client_for(
            answering(), proof_for(ttl=timedelta(hours=1)), clock=Clock(T0 + timedelta(hours=1))
        )


@pytest.mark.asyncio
async def test_a_proof_expiring_between_two_probes_stops_the_next_one() -> None:
    clock = Clock()
    transport = answering()

    async with client_for(transport, proof_for(ttl=timedelta(hours=1)), clock=clock) as client:
        await client.probe(ProbeId.GIT_HEAD)
        clock.moment = T0 + timedelta(hours=1, seconds=1)
        with pytest.raises(ExpiredProofError):
            await client.probe(ProbeId.SERVER_STATUS)

    assert len(transport.requests) == 1


@pytest.mark.asyncio
async def test_a_proof_only_ever_reaches_its_own_origin() -> None:
    transport = answering()
    proof = proof_for("https://example.com:8443")

    async with client_for(transport, proof) as client:
        for probe in ProbeId:
            await client.probe(probe)

    assert {request.headers["host"] for request in transport.requests} == {"example.com:8443"}
    assert {request.url.port for request in transport.requests} == {8443}
    assert {request.url.host for request in transport.requests} == {PUBLIC}


# --- Adresses, DNS, privé, loopback ---


@pytest.mark.asyncio
async def test_no_dns_resolution_ever_happens(monkeypatch) -> None:
    def forbidden(*args, **kwargs):
        raise AssertionError("aucune résolution DNS autorisée")

    for name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex"):
        monkeypatch.setattr(socket, name, forbidden)
    transport = answering()

    async with client_for(transport) as client:
        for probe in ProbeId:
            await client.probe(probe)

    assert len(transport.requests) == 3


@pytest.mark.asyncio
async def test_every_pinned_address_is_revalidated_so_a_poisoned_proof_cannot_reach_private() -> (
    None
):
    poisoned = proof_for(addresses=(PUBLIC, "10.0.0.5"))

    with pytest.raises(NonPublicAddressError):
        client_for(answering(), poisoned)


@pytest.mark.parametrize("address", ["10.0.0.5", "192.168.1.9", "172.16.0.2", "fd00::1"])
def test_private_addresses_need_allow_private(address) -> None:
    proof = proof_for("http://lab.example", (address,))

    with pytest.raises(NonPublicAddressError):
        client_for(answering(), proof)
    assert client_for(answering(), proof, allow_private=True) is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("scheme", ["http", "https"])
async def test_the_loopback_exemption_does_not_bypass_allow_private(scheme) -> None:
    proof = proof_for(f"{scheme}://localhost:8080", ("127.0.0.1",), OwnershipMethod.LOOPBACK)
    transport = answering()

    with pytest.raises(NonPublicAddressError):
        client_for(transport, proof)
    async with client_for(transport, proof, allow_private=True) as client:
        await client.probe(ProbeId.GIT_HEAD)

    assert len(transport.requests) == 1


def test_http_is_refused_for_a_public_host_but_https_is_fine() -> None:
    with pytest.raises(InvalidTargetError, match="HTTPS is mandatory to probe a public host"):
        client_for(answering(), proof_for("http://example.com"))
    assert client_for(answering(), proof_for("https://example.com")) is not None


@pytest.mark.asyncio
async def test_http_is_accepted_for_an_authorised_private_host() -> None:
    proof = proof_for("http://lab.example", ("10.0.0.5",))
    transport = answering()

    async with client_for(transport, proof, allow_private=True) as client:
        await client.probe(ProbeId.DIRECTORY_LISTING)

    assert transport.requests[0].url.host == "10.0.0.5"


# --- Redirections, corps, disque ---


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
async def test_a_redirect_is_returned_not_followed_and_its_target_never_contacted(status) -> None:
    transport = RecordingTransport(
        lambda request: httpx.Response(status, headers={"Location": "https://evil.example/x"})
    )

    async with client_for(transport) as client:
        response = await client.probe(ProbeId.GIT_HEAD)

    assert response.status_code == status
    assert [request.headers["host"] for request in transport.requests] == ["example.com"]


@pytest.mark.asyncio
async def test_a_same_origin_redirect_with_a_query_is_not_followed_either() -> None:
    transport = RecordingTransport(
        lambda request: httpx.Response(302, headers={"Location": "/.git/HEAD?x=1"})
    )

    async with client_for(transport) as client:
        response = await client.probe(ProbeId.SERVER_STATUS)

    assert response.status_code == 302 and len(transport.requests) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("size", "truncated"),
    [(0, False), (100, False), (4095, False), (4096, False), (4097, True), (50_000, True)],
)
async def test_the_body_is_capped_at_four_kibibytes(size, truncated) -> None:
    async with client_for(answering(body=b"A" * size)) as client:
        response = await client.probe(ProbeId.DIRECTORY_LISTING)

    assert len(response.content) == min(size, PROBE_BODY_LIMIT_BYTES) == min(size, 4096)
    assert response.truncated is truncated


@pytest.mark.asyncio
async def test_compressed_data_without_its_end_is_a_truncated_body() -> None:
    async def body() -> AsyncIterator[bytes]:
        yield gzip.compress(b"ref: refs/heads/main")[:-8]

    answer = httpx.Response(200, headers={"Content-Encoding": "gzip"}, content=body())
    async with client_for(RecordingTransport(lambda request: answer)) as client:
        response = await client.probe(ProbeId.GIT_HEAD)

    assert response.content == b"ref: refs/heads/main" and response.truncated is True


@pytest.mark.asyncio
async def test_a_large_declared_length_is_truncated_not_refused() -> None:
    big = httpx.Response(200, headers={"Content-Length": "9999999"}, content=b"B" * 9000)

    async with client_for(RecordingTransport(lambda request: big)) as client:
        response = await client.probe(ProbeId.DIRECTORY_LISTING)

    assert len(response.content) == 4096 and response.truncated is True


@pytest.mark.asyncio
async def test_a_cut_connection_stops_the_probes(monkeypatch) -> None:
    def cut(request: httpx.Request) -> httpx.Response:
        raise httpx.RemoteProtocolError("réponse tronquée")

    transport = RecordingTransport(cut)

    async with client_for(transport) as client:
        with pytest.raises(httpx.RemoteProtocolError):
            await client.probe(ProbeId.GIT_HEAD)
        with pytest.raises(ProbesHaltedError):
            await client.probe(ProbeId.SERVER_STATUS)

    assert len(transport.requests) == 1


@pytest.mark.asyncio
async def test_nothing_is_written_to_disk(tmp_path, monkeypatch) -> None:
    def forbidden(*args, **kwargs):
        raise AssertionError("aucune écriture sur disque autorisée")

    monkeypatch.chdir(tmp_path)
    original_open = builtins.open
    monkeypatch.setattr(os, "open", forbidden)
    monkeypatch.setattr(tempfile, "mkstemp", forbidden)
    monkeypatch.setattr(tempfile, "NamedTemporaryFile", forbidden)
    monkeypatch.setattr(os, "replace", forbidden)

    def guarded_open(file, mode="r", *args, **kwargs):
        if any(flag in mode for flag in "wax+"):
            forbidden()
        return original_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", guarded_open)

    async with client_for(answering(body=b"C" * 9000)) as client:
        for probe in ProbeId:
            await client.probe(probe)

    assert list(tmp_path.iterdir()) == []


# --- Budget, 429/503, erreurs, durée ---


@pytest.mark.asyncio
async def test_the_global_budget_is_twelve_requests() -> None:
    transport = answering()

    async with client_for(transport) as client:
        for _ in range(MAX_PROBE_REQUESTS):
            await client.probe(ProbeId.GIT_HEAD)
        with pytest.raises(RequestBudgetError):
            await client.probe(ProbeId.GIT_HEAD)
        with pytest.raises(ProbesHaltedError):
            await client.probe(ProbeId.SERVER_STATUS)

    assert MAX_PROBE_REQUESTS == 12 and len(transport.requests) == 12


@pytest.mark.asyncio
async def test_retries_count_against_the_budget() -> None:
    calls = {"count": 0}

    def flaky(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(429 if calls["count"] % 2 else 200)

    transport = RecordingTransport(flaky)

    async with client_for(transport) as client:
        for _ in range(6):  # chaque sonde coûte deux requêtes : 429 puis 200
            await client.probe(ProbeId.GIT_HEAD)
        with pytest.raises(RequestBudgetError):
            await client.probe(ProbeId.GIT_HEAD)

    assert len(transport.requests) == 12


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [429, 503])
async def test_repeated_throttling_stops_everything_after_three_requests(status) -> None:
    transport = answering(status)
    delays: list[float] = []

    async def sleep(delay: float) -> None:
        delays.append(delay)

    async with client_for(transport, sleeper=sleep) as client:
        with pytest.raises(RepeatedThrottleError):
            await client.probe(ProbeId.GIT_HEAD)
        with pytest.raises(ProbesHaltedError):
            await client.probe(ProbeId.SERVER_STATUS)

    assert len(transport.requests) == 3
    assert delays == [1.0, 2.0]  # comportement documenté : attente exponentielle bornée


@pytest.mark.asyncio
async def test_a_single_throttle_is_retried_then_succeeds() -> None:
    statuses = iter([503, 200])
    transport = RecordingTransport(lambda request: httpx.Response(next(statuses)))

    async with client_for(transport) as client:
        response = await client.probe(ProbeId.SERVER_STATUS)

    assert response.status_code == 200 and len(transport.requests) == 2


@pytest.mark.asyncio
async def test_repeated_connection_errors_stop_everything() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refusée")

    transport = RecordingTransport(refuse)

    async with client_for(transport) as client:
        with pytest.raises(RepeatedConnectionError):
            await client.probe(ProbeId.GIT_HEAD)
        with pytest.raises(ProbesHaltedError):
            await client.probe(ProbeId.DIRECTORY_LISTING)

    assert len(transport.requests) == 3


@pytest.mark.asyncio
async def test_the_scan_duration_limit_stops_the_probes() -> None:
    now = {"t": 0.0}
    transport = answering()

    async with client_for(transport, monotonic=lambda: now["t"]) as client:
        await client.probe(ProbeId.GIT_HEAD)
        now["t"] = 10_000.0
        with pytest.raises(TimeoutError):
            await client.probe(ProbeId.SERVER_STATUS)
        with pytest.raises(ProbesHaltedError):
            await client.probe(ProbeId.DIRECTORY_LISTING)

    assert len(transport.requests) == 1


@pytest.mark.asyncio
async def test_the_rate_limit_is_kept() -> None:
    limited = ActiveProbeClient(
        proof_for(),
        limits=ScanLimits(requests_per_second=1),
        transport=answering(),
        clock=Clock(),
    )

    started = time.monotonic()
    async with limited:
        for probe in ProbeId:
            await limited.probe(probe)

    assert time.monotonic() - started >= 1.5  # trois requêtes à 1 par seconde
