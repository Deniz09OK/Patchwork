"""`patchwork verify --check` : autorisation exigée, codes de sortie, messages sans jeton."""

import pytest
from typer.testing import CliRunner

import patchwork.cli as cli
from patchwork.cli import app
from patchwork.safety.errors import InvalidTargetError, NonPublicAddressError
from patchwork.safety.ownership import Origin, OwnershipMethod, _grant
from patchwork.safety.verification import Outcome, RefusalReason, VerificationRefused
from tests.unit.test_verification import PUBLIC, T0

runner = CliRunner()
TOKEN_LIKE = "S3cr3t-" + "B" * 36


def proof(method: OwnershipMethod = OwnershipMethod.WELL_KNOWN):
    from datetime import timedelta

    return _grant(
        Origin.parse("https://example.com"),
        method,
        verified_at=T0,
        expires_at=T0 + timedelta(hours=24),
        fingerprint=None if method is OwnershipMethod.LOOPBACK else "0123456789ab",
        pinned_addresses=(PUBLIC,),
    )


@pytest.fixture
def calls(monkeypatch) -> list[dict]:
    recorded: list[dict] = []

    async def fake(store, origin, **options):
        recorded.append({"origin": str(origin), **options})
        return proof()

    monkeypatch.setattr(cli, "verify_ownership", fake)
    return recorded


def failing(monkeypatch, error: BaseException) -> None:
    async def fake(store, origin, **options):
        raise error

    monkeypatch.setattr(cli, "verify_ownership", fake)


def test_check_without_authorization_is_refused_before_any_verification(calls) -> None:
    result = runner.invoke(app, ["verify", "https://example.com", "--check"])

    assert result.exit_code == 2
    assert calls == []
    assert "--i-am-authorized" in result.output


def test_check_with_authorization_reports_the_proof(calls) -> None:
    result = runner.invoke(app, ["verify", "https://example.com", "--check", "--i-am-authorized"])

    assert result.exit_code == 0
    assert "Ownership verified for https://example.com" in result.output
    assert "well-known" in result.output and "0123456789ab" in result.output
    assert PUBLIC in result.output
    assert calls == [{"origin": "https://example.com", "allow_private": False}]


def test_allow_private_is_forwarded_only_when_requested(calls) -> None:
    runner.invoke(
        app, ["verify", "http://10.0.0.5", "--check", "--i-am-authorized", "--allow-private"]
    )

    assert calls[0]["allow_private"] is True


def test_the_loopback_exemption_is_reported_explicitly(monkeypatch) -> None:
    async def fake(store, origin, **options):
        return proof(OwnershipMethod.LOOPBACK)

    monkeypatch.setattr(cli, "verify_ownership", fake)

    result = runner.invoke(
        app, ["verify", "http://localhost:8080", "--check", "--i-am-authorized", "--allow-private"]
    )

    assert result.exit_code == 0
    assert "loopback_exempt" in result.output and "No request was sent" in result.output


@pytest.mark.parametrize("flags", [["--i-am-authorized"], ["--allow-private"]])
def test_authorization_flags_without_check_are_a_usage_error(calls, flags) -> None:
    result = runner.invoke(app, ["verify", "https://example.com", *flags])

    assert result.exit_code == 2 and calls == []


def test_an_invalid_origin_is_a_usage_error_even_with_check(calls) -> None:
    result = runner.invoke(app, ["verify", "https://example.com/chemin", "--check", "-h"])
    invalid = runner.invoke(
        app, ["verify", "https://example.com/chemin", "--check", "--i-am-authorized"]
    )

    assert result.exit_code == 0  # l'aide ne vérifie rien
    assert invalid.exit_code == 2 and calls == []


@pytest.mark.parametrize(
    ("reason", "code"),
    [
        (RefusalReason.NO_CHALLENGE, 2),
        (RefusalReason.INSECURE_SCHEME, 2),
        (RefusalReason.NOT_PROVEN, 2),
        (RefusalReason.EXPIRED, 2),
        (RefusalReason.UNAVAILABLE, 3),
    ],
)
def test_refusals_map_to_exit_codes_without_leaking_anything(monkeypatch, reason, code) -> None:
    failing(monkeypatch, VerificationRefused(reason, ((".well-known file", Outcome.ERROR),)))

    result = runner.invoke(app, ["verify", "https://example.com", "--check", "--i-am-authorized"])

    assert result.exit_code == code
    assert "Verification refused" in result.output
    assert (TOKEN_LIKE in result.output) is False


def test_a_non_public_target_asks_for_allow_private(monkeypatch) -> None:
    failing(
        monkeypatch,
        NonPublicAddressError(
            "The host 'lab.example' resolves to the non-public address '10.0.0.5'."
        ),
    )

    result = runner.invoke(app, ["verify", "https://lab.example", "--check", "--i-am-authorized"])

    assert result.exit_code == 2 and "--allow-private" in result.output


@pytest.mark.parametrize(
    "error", [InvalidTargetError("No address found for the host 'example.com'."), TimeoutError()]
)
def test_safety_and_network_errors_are_execution_errors(monkeypatch, error) -> None:
    failing(monkeypatch, error)

    result = runner.invoke(app, ["verify", "https://example.com", "--check", "--i-am-authorized"])

    assert result.exit_code == 3 and "Could not verify" in result.output
