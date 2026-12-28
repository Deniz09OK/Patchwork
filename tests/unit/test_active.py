"""Exécuteur de sondes : arrêt propre, correspondance des incidents, jamais « non exposée »."""

from datetime import UTC, datetime, timedelta

import httpx
import pytest

import patchwork.active as active
from patchwork.active import ProbeRun, run_probes
from patchwork.exposure.interpret import Outcome, Reason
from patchwork.models import Confidence
from patchwork.safety.catalog import ProbeId, ProbeResponse
from patchwork.safety.errors import (
    ExpiredProofError,
    InvalidTargetError,
    LongWaitError,
    NestedCompressionError,
    ProbesHaltedError,
    RepeatedConnectionError,
    RepeatedThrottleError,
    RequestBudgetError,
    ResponseTooSlowError,
    UnreadCompressionError,
)
from patchwork.safety.ownership import Origin, OwnershipMethod, _grant

T0 = datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)


def proof(origin: str = "https://lab.example", address: str = "93.184.216.34"):
    return _grant(
        Origin.parse(origin),
        OwnershipMethod.WELL_KNOWN,
        verified_at=T0,
        expires_at=T0 + timedelta(hours=24),
        fingerprint="0123456789ab",
        pinned_addresses=(address,),
    )


def response(probe: ProbeId, status: int = 404, body: bytes = b"") -> ProbeResponse:
    return ProbeResponse(probe, status, {"content-type": "text/html"}, body, truncated=False)


class FakeClient:
    """Rejoue un script : une réponse ou une exception par sonde, dans l'ordre."""

    script: list[object] = []
    calls: list[ProbeId] = []

    def __init__(self, *args, **kwargs) -> None:
        pass

    async def __aenter__(self) -> "FakeClient":
        return self

    async def __aexit__(self, *args) -> None:
        return None

    async def probe(self, probe: ProbeId) -> ProbeResponse:
        type(self).calls.append(probe)
        item = type(self).script.pop(0)
        if isinstance(item, BaseException):
            raise item
        assert isinstance(item, ProbeResponse)
        return item


@pytest.fixture
def fake(monkeypatch) -> type[FakeClient]:
    FakeClient.script = []
    FakeClient.calls = []
    monkeypatch.setattr(active, "ActiveProbeClient", FakeClient)
    return FakeClient


async def run(script: list[object], fake_client: type[FakeClient]) -> ProbeRun:
    fake_client.script = list(script)
    return await run_probes(proof(), allow_private=False)


@pytest.mark.asyncio
async def test_a_complete_run_covers_the_catalogue_in_order(fake) -> None:
    result = await run([response(probe) for probe in ProbeId], fake)

    assert [item.probe_id for item in result.results] == list(ProbeId) == fake.calls
    assert all(item.outcome is Outcome.NOT_EXPOSED for item in result.results)
    assert not result.incomplete and result.problems == () and result.exposed == ()


@pytest.mark.asyncio
async def test_exposures_are_listed_and_do_not_make_the_run_incomplete(fake) -> None:
    head = response(ProbeId.GIT_HEAD, 200, b"ref: refs/heads/main\n")

    result = await run(
        [head, response(ProbeId.SERVER_STATUS), response(ProbeId.DIRECTORY_LISTING)], fake
    )

    assert [item.probe_id for item in result.exposed] == [ProbeId.GIT_HEAD]
    assert not result.incomplete


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("error", "message"),
    [
        (RepeatedThrottleError("x"), "rate limiting"),
        (RepeatedConnectionError("x"), "unreachable"),
        (TimeoutError(), "maximum scan duration"),
        (httpx.ReadError("secret-content"), "network error"),
        (InvalidTargetError("secret-content"), "safety rules"),
        (LongWaitError("The target asks to wait 60 s."), "The target asks to wait 60 s"),
        (NestedCompressionError("Compressed twice."), "Compressed twice"),
        (UnreadCompressionError("Compressed with br."), "Compressed with br"),
        (ResponseTooSlowError("Not complete."), "Not complete"),
    ],
)
async def test_an_incident_stops_the_following_probes(fake, error, message) -> None:
    result = await run([response(ProbeId.GIT_HEAD), error], fake)

    reasons = [item.reason for item in result.results]
    assert reasons == [Reason.NOT_FOUND, Reason.PROBE_FAILED, Reason.PROBES_HALTED]
    assert fake.calls == [ProbeId.GIT_HEAD, ProbeId.SERVER_STATUS]  # la troisième n'est pas envoyée
    assert result.incomplete and len(result.problems) == 1 and message in result.problems[0]
    assert "secret-content" not in "".join(result.problems)  # jamais le détail de l'erreur
    assert all(item.outcome is not Outcome.NOT_EXPOSED for item in result.results[1:])


@pytest.mark.asyncio
async def test_an_exhausted_budget_is_reported_as_such(fake) -> None:
    result = await run([response(ProbeId.GIT_HEAD), RequestBudgetError("x")], fake)

    assert [item.reason for item in result.results][1:] == [
        Reason.BUDGET_EXHAUSTED,
        Reason.PROBES_HALTED,
    ]
    assert result.problems == ("request budget exhausted",)


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [ExpiredProofError("x"), ProbesHaltedError("x")])
async def test_an_expired_proof_or_a_halted_client_stops_cleanly(fake, error) -> None:
    result = await run([response(ProbeId.GIT_HEAD), error], fake)

    assert [item.reason for item in result.results][1:] == [Reason.PROBES_HALTED] * 2
    assert result.incomplete and len(fake.calls) == 2


@pytest.mark.asyncio
async def test_an_inconclusive_probe_makes_the_run_incomplete(fake) -> None:
    result = await run(
        [
            response(ProbeId.GIT_HEAD, 302),
            response(ProbeId.SERVER_STATUS),
            response(ProbeId.DIRECTORY_LISTING),
        ],
        fake,
    )

    assert result.results[0].outcome is Outcome.INCONCLUSIVE
    assert result.incomplete and result.problems == ()


def redirect(probe: ProbeId, location: str | None, status: int = 302) -> ProbeResponse:
    headers = {} if location is None else {"location": location}
    return ProbeResponse(probe, status, headers, b"", truncated=False)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize("location", ["/login.php", "https://lab.example/fr/", "home?next=/"])
async def test_a_home_page_that_redirects_to_another_page_has_no_listing(
    fake, status: int, location: str
) -> None:
    listing = redirect(ProbeId.DIRECTORY_LISTING, location, status)
    others = [response(ProbeId.GIT_HEAD), response(ProbeId.SERVER_STATUS)]

    result = await run([*others, listing], fake)

    found = result.results[2]
    assert (found.outcome, found.confidence, found.reason) == (
        Outcome.NOT_EXPOSED,
        Confidence.POSSIBLE,
        Reason.SIGNATURE_ABSENT,
    )
    assert found.status_code == status and not result.incomplete and result.problems == ()
    assert fake.calls == list(ProbeId)  # the redirect is not followed


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("probe", "location", "status"),
    [
        (ProbeId.GIT_HEAD, "/login.php", 302),
        (ProbeId.SERVER_STATUS, "/login.php", 302),
        (ProbeId.DIRECTORY_LISTING, "https://other.example/login.php", 302),
        (ProbeId.DIRECTORY_LISTING, "http://lab.example/login.php", 302),
        (ProbeId.DIRECTORY_LISTING, "/", 302),
        (ProbeId.DIRECTORY_LISTING, "http://[", 302),
        (ProbeId.DIRECTORY_LISTING, None, 302),
        (ProbeId.DIRECTORY_LISTING, "/login.php", 304),  # not a redirect
    ],
)
async def test_every_other_redirect_stays_inconclusive(fake, probe, location, status) -> None:
    script = [
        redirect(item, location, status) if item is probe else response(item) for item in ProbeId
    ]

    result = await run(script, fake)

    found = next(item for item in result.results if item.probe_id is probe)
    assert found.outcome is Outcome.INCONCLUSIVE and result.incomplete


@pytest.mark.asyncio
async def test_an_expired_proof_at_the_start_sends_nothing() -> None:
    late = lambda: T0 + timedelta(days=2)  # noqa: E731

    result = await run_probes(proof(), allow_private=False, clock=late)

    assert [item.reason for item in result.results] == [Reason.NOT_RUN] * 3
    assert result.problems == ("ownership proof expired",) and result.incomplete


@pytest.mark.asyncio
async def test_a_private_address_without_allow_private_sends_nothing() -> None:
    result = await run_probes(
        proof("http://lab.example", "10.0.0.5"), allow_private=False, clock=lambda: T0
    )

    assert [item.reason for item in result.results] == [Reason.NOT_RUN] * 3
    assert result.problems == ("request refused by the safety rules",)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "address",
    [
        "169.254.169.254",
        "255.255.255.255",
        "240.0.0.1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",  # Teredo (RFC 4380)
    ],
)
async def test_allow_private_never_unlocks_always_blocked_ranges_for_probes(address: str) -> None:
    result = await run_probes(
        proof("http://lab.example", address), allow_private=True, clock=lambda: T0
    )

    assert [item.reason for item in result.results] == [Reason.NOT_RUN] * 3
    assert result.problems == ("request refused by the safety rules",)


@pytest.mark.asyncio
async def test_a_forged_proof_is_refused_without_any_probe() -> None:
    from types import SimpleNamespace

    fake_proof = SimpleNamespace(origin="x", pinned_addresses=("1.1.1.1",))

    result = await run_probes(fake_proof, allow_private=False)  # type: ignore[arg-type]

    assert all(item.reason is Reason.NOT_RUN for item in result.results)
