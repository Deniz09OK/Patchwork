"""Isole tous les tests du vrai dossier ~/.patchwork de l'utilisateur."""

import pytest


@pytest.fixture(autouse=True)
def isolated_user_state(monkeypatch, tmp_path_factory) -> None:
    state = tmp_path_factory.mktemp("patchwork-state")
    monkeypatch.setattr("patchwork.cli.CACHE_PATH", state / "cache.sqlite3")
    monkeypatch.setattr("patchwork.cli.CHALLENGE_PATH", state / "challenges.json")
