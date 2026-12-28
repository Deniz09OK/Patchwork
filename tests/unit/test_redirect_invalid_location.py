"""Une redirection vers une URL malformée est refusée proprement, jamais une exception brute."""

import httpx
import pytest
from typer.testing import CliRunner

from patchwork.cli import app
from patchwork.config import ScanLimits
from patchwork.recon.crawler import BoundedCrawler
from patchwork.safety.client import TargetClient
from patchwork.safety.errors import RedirectPolicyError
from patchwork.safety.ownership import ChallengeStore, Origin
from patchwork.safety.policy import TargetPolicy
from patchwork.safety.verification import (
    Outcome,
    VerificationRefused,
    _redirect_outcome,
    verify_ownership,
)
from tests.fakes import FakeResolver, RecordingTransport

PUBLIC_IP = "93.184.216.34"
HOME = "https://example.com"
TOKEN = "Tk3n-" + "A" * 38
MALFORMED = [
    "http://[::1",
    "http://[",
    "https://exa mple.org/",
    "http://a\x00b/",
    "/chemin\x07avec-controle",
    "http://exemple.org/\x1b[31m",
    "http://xn--/",
    "http://xn--a/",
    "https://example.com:65536/",
]
# Aucune de ces redirections ne prouve quoi que ce soit : erreur ou autre origine.
REFUSED_OUTCOMES = {Outcome.ERROR, Outcome.REDIRECT_CROSS_ORIGIN}
NON_HTTP = ["javascript:alert(1)", "mailto:a@b.example", "data:text/html,x", "tel:+33123456789"]
runner = CliRunner()


def html(content: str) -> httpx.Response:
    return httpx.Response(200, headers={"Content-Type": "text/html"}, content=content.encode())


# --- policy.validate_redirect ---------------------------------------------------------------


@pytest.mark.parametrize("location", [*MALFORMED, *NON_HTTP])
def test_validate_redirect_refuses_malformed_or_non_http_locations(location: str) -> None:
    with pytest.raises(RedirectPolicyError) as error:
        TargetPolicy().validate_redirect(httpx.URL("https://example.com/"), location)

    assert error.value.__class__ is RedirectPolicyError
    assert location not in str(error.value)  # le Location brut n'est jamais recopié


# --- verification._redirect_outcome ---------------------------------------------------------


@pytest.mark.parametrize("location", [*MALFORMED, *NON_HTTP])
def test_redirect_outcome_never_raises_on_a_malformed_location(location: str) -> None:
    origin = Origin.parse(HOME)

    outcome = _redirect_outcome(origin, httpx.URL(f"{HOME}/"), location)

    assert outcome in REFUSED_OUTCOMES


@pytest.mark.asyncio
@pytest.mark.parametrize("location", [*MALFORMED, *NON_HTTP])
async def test_verification_refuses_without_exception_on_a_malformed_redirect(
    tmp_path, location: str
) -> None:
    store = ChallengeStore(tmp_path / "challenges.json", token_factory=lambda: TOKEN)
    store.issue(Origin.parse(HOME))
    transport = RecordingTransport(
        lambda request: httpx.Response(302, headers={"Location": location})
    )

    with pytest.raises(VerificationRefused) as error:
        await verify_ownership(
            store,
            Origin.parse(HOME),
            resolver=FakeResolver((PUBLIC_IP,)),
            transport=transport,
        )

    assert len(error.value.attempts) == 2
    assert all(outcome in REFUSED_OUTCOMES for _, outcome in error.value.attempts)


# --- client et crawl ------------------------------------------------------------------------


def make_client(handler) -> TargetClient:
    return TargetClient(
        limits=ScanLimits(requests_per_second=10),
        resolver=FakeResolver((PUBLIC_IP,)),
        transport=RecordingTransport(handler),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("location", [*MALFORMED, *NON_HTTP])
async def test_client_turns_a_malformed_location_into_a_policy_refusal(location: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": location})

    async with make_client(handler) as client:
        # Selon la forme, httpx signale lui-même l'erreur (RemoteProtocolError) ou laisse passer
        # InvalidURL : les deux deviennent le même refus de politique.
        with pytest.raises(RedirectPolicyError, match=r"^The redirect contains an invalid URL\.$"):
            await client.get("https://example.com/")


@pytest.mark.asyncio
async def test_another_protocol_error_is_not_taken_for_a_redirect() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.RemoteProtocolError("réponse illisible")

    async with make_client(handler) as client:
        with pytest.raises(httpx.RemoteProtocolError):
            await client.get("https://example.com/")


@pytest.mark.asyncio
@pytest.mark.parametrize("location", [*MALFORMED, *NON_HTTP])
async def test_a_malformed_redirect_on_a_child_page_only_stops_that_branch(location: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        if request.url.path == "/":
            return html('<a href="/mauvais">x</a><a href="/bon">y</a>')
        if request.url.path == "/mauvais":
            return httpx.Response(302, headers={"Location": location})
        return html("<p>ok</p>")

    async with make_client(handler) as client:
        result = await BoundedCrawler(client).crawl("https://example.com/")

    assert [item.http.url for item in result.observations] == [
        "https://example.com/",
        "https://example.com/bon",
    ]
    assert [error.url for error in result.errors] == ["https://example.com/mauvais"]
    assert not result.interrupted
    assert location not in result.errors[0].message


@pytest.mark.parametrize("location", [*MALFORMED, *NON_HTTP])
def test_cli_exit_code_for_a_malformed_redirect_on_the_root_page(monkeypatch, location) -> None:
    """Racine redirigée vers une URL malformée : aucune page explorée (code 3), sans trace."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        return httpx.Response(302, headers={"Location": location})

    def factory(**options) -> TargetClient:
        return TargetClient(
            limits=options["limits"],
            resolver=FakeResolver((PUBLIC_IP,)),
            transport=RecordingTransport(handler),
        )

    monkeypatch.setattr("patchwork.cli.TargetClient", factory)

    result = runner.invoke(app, ["scan", "https://example.com/", "--i-am-authorized"])

    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert result.exit_code == 3  # EXECUTION_ERROR ; 1 (FINDINGS) serait trompeur
    assert (
        "page not explored https://example.com/: The redirect contains an invalid URL.\n"
        in result.output
    )
    assert location not in result.output
