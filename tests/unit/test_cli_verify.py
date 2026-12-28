"""Commande `patchwork verify` : défi local, aucune requête réseau, jeton affiché une seule fois."""

import hashlib
import json
import os
import re
import socket
from pathlib import Path

import pytest
from typer.testing import CliRunner

import patchwork.cli as cli
from patchwork.cli import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def no_network(monkeypatch) -> None:
    def forbidden(*args, **kwargs):
        raise AssertionError("verify ne doit envoyer aucune requête ni résoudre aucun nom")

    for name in ("getaddrinfo", "gethostbyname", "create_connection"):
        monkeypatch.setattr(socket, name, forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)


def state() -> Path:
    return cli.CHALLENGE_PATH


def token_of(output: str) -> str:
    lines = output.splitlines()
    index = next(i for i, line in enumerate(lines) if line.startswith("Token"))
    return lines[index + 1].strip()


def contains(haystack: str | bytes, needle: str) -> bool:
    text = haystack.decode("utf-8") if isinstance(haystack, bytes) else haystack
    return needle in text


def test_state_file_of_the_tests_is_never_the_real_user_directory() -> None:
    real = Path.home() / ".patchwork"

    assert real not in state().parents
    assert str(state()).startswith(str(Path(state()).anchor))
    assert contains(str(state()), "patchwork-state")


def test_verify_prints_the_instructions_and_stores_only_the_hash() -> None:
    result = runner.invoke(app, ["verify", "https://Example.com"])
    token = token_of(result.stdout)
    document = json.loads(state().read_bytes())

    assert result.exit_code == 0
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token) is not None
    assert contains(result.stdout, "Ownership challenge created for https://example.com")
    assert contains(result.stdout, "valid 24 h")
    assert contains(result.stdout, "https://example.com/.well-known/patchwork-verify.txt")
    assert contains(result.stdout, f'<meta name="patchwork-verify" content="{token}">')
    assert contains(result.stdout, "shown only once")
    assert contains(result.stdout, "This command sends no request")
    assert contains(
        result.stdout, "Challenge identifier: " + document["challenges"][0]["token_sha256"][:12]
    )
    assert document["challenges"][0]["token_sha256"] == hashlib.sha256(token.encode()).hexdigest()
    assert contains(state().read_bytes(), token) is False
    assert contains(result.stderr, token) is False


def test_verify_does_not_require_the_authorization_flag() -> None:
    assert runner.invoke(app, ["verify", "https://example.com"]).exit_code == 0


def test_running_verify_again_replaces_the_challenge_with_a_new_token() -> None:
    first = runner.invoke(app, ["verify", "https://example.com"])
    second = runner.invoke(app, ["verify", "https://EXAMPLE.com:443/"])
    old, new = token_of(first.stdout), token_of(second.stdout)
    entries = json.loads(state().read_bytes())["challenges"]

    assert second.exit_code == 0
    assert contains(second.stdout, "The previous challenge of this origin is replaced")
    assert contains(first.stdout, "replaced") is False
    assert (old == new) is False
    assert len(entries) == 1
    assert entries[0]["token_sha256"] == hashlib.sha256(new.encode()).hexdigest()
    assert contains(state().read_bytes(), hashlib.sha256(old.encode()).hexdigest()) is False


def test_different_origins_keep_independent_challenges() -> None:
    runner.invoke(app, ["verify", "https://example.com"])
    runner.invoke(app, ["verify", "https://example.com:8443"])
    runner.invoke(app, ["verify", "http://example.com"])

    origins = sorted(entry["origin"] for entry in json.loads(state().read_bytes())["challenges"])

    assert origins == ["http://example.com", "https://example.com", "https://example.com:8443"]


@pytest.mark.parametrize(
    "url",
    [
        "example.com",
        "ftp://example.com",
        "https://example.com/chemin",
        "https://example.com?x=1",
        "https://example.com#f",
        "https://user:secret@example.com",
        "https://example.com:0",
        "https://127.1",
        "",
    ],
)
def test_invalid_origins_are_a_usage_error_and_write_nothing(url: str) -> None:
    result = runner.invoke(app, ["verify", url])

    assert result.exit_code == 2
    assert contains(result.output, "Invalid origin")
    assert contains(result.output, "Example: https://example.org")
    assert not state().exists()


def test_the_secret_in_a_rejected_url_is_not_echoed() -> None:
    result = runner.invoke(app, ["verify", "https://user:supersecret@example.com"])

    assert contains(result.output, "supersecret") is False


def test_corrupted_state_is_reported_set_aside_and_replaced() -> None:
    state().parent.mkdir(parents=True, exist_ok=True)
    state().write_bytes(b"corrompu")

    result = runner.invoke(app, ["verify", "https://example.com"])

    assert result.exit_code == 0
    assert contains(result.stderr, "Warning: corrupted state file")
    assert state().with_name("challenges.json.corrupt").read_bytes() == b"corrompu"
    assert json.loads(state().read_bytes())["version"] == 1


def test_unwritable_state_is_a_clean_failure_without_traceback(monkeypatch, tmp_path) -> None:
    blocker = tmp_path / "pas-un-dossier"
    blocker.write_text("fichier", encoding="utf-8")
    monkeypatch.setattr(cli, "CHALLENGE_PATH", blocker / "challenges.json")

    result = runner.invoke(app, ["verify", "https://example.com"])

    assert result.exit_code == 3
    assert contains(result.output, "Could not write the state file")
    assert contains(result.output, "Traceback") is False
    assert isinstance(result.exception, SystemExit)


def test_a_protected_state_folder_is_a_clean_failure(monkeypatch, protected_folder) -> None:
    monkeypatch.setattr(cli, "CHALLENGE_PATH", protected_folder / "challenges.json")

    result = runner.invoke(app, ["verify", "https://example.com"])

    assert result.exit_code == 3 and isinstance(result.exception, SystemExit)
    assert contains(result.output, "Could not write the state file")
    assert list(protected_folder.iterdir()) == []


def test_permissions_warning_is_shown_only_when_they_are_not_guaranteed() -> None:
    result = runner.invoke(app, ["verify", "https://example.com"])
    warned = contains(result.stderr, "restrictive permissions of the state file are not guaranteed")

    assert warned is (os.name != "posix")
    if warned:
        assert contains(result.stderr, "never the token")


def test_verify_appears_in_the_help() -> None:
    result = runner.invoke(app, ["--help"])
    text = re.sub(r"\x1b\[[0-9;]*m", "", result.output)

    assert contains(text, "verify")
