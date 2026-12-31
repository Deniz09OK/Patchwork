"""Isole tous les tests du vrai dossier ~/.patchwork de l'utilisateur."""

import os
import subprocess
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

from patchwork.ai import loopback, online
from patchwork.settings import KNOWN_SETTINGS
from tests.fakes import FAKE_AI_PORTS


@pytest.fixture(autouse=True)
def isolated_user_state(monkeypatch, tmp_path_factory) -> None:
    state = tmp_path_factory.mktemp("patchwork-state")
    monkeypatch.setattr("patchwork.cli.CACHE_PATH", state / "cache.sqlite3")
    monkeypatch.setattr("patchwork.cli.CHALLENGE_PATH", state / "challenges.json")
    monkeypatch.setattr("patchwork.cli.SETTINGS_PATH", state / ".env")
    for name in KNOWN_SETTINGS:  # a command that a test starts does not receive them either
        monkeypatch.delenv(name, raising=False)


class OnlyFakeAIServers(httpx.AsyncBaseTransport):
    """A real connection, but only to a fake server that the current test started."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.port not in FAKE_AI_PORTS:
            raise AssertionError(f"no test may call a real AI: port {request.url.port}")
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


@pytest.fixture(autouse=True)
def no_real_ai(monkeypatch) -> Iterator[None]:
    """An AI can run on this computer, and a service can be online: every connector is locked, and
    nothing else. The transport of the online one is never opened, so there is no DNS query either.
    """
    opened = loopback.open_transport
    monkeypatch.setattr(loopback, "open_transport", lambda: OnlyFakeAIServers(opened()))

    def refuse() -> httpx.AsyncBaseTransport:
        raise AssertionError("no test may go online")

    monkeypatch.setattr(online, "open_transport", refuse)
    yield
    FAKE_AI_PORTS.clear()


@pytest.fixture
def protected_folder(tmp_path) -> Iterator[Path]:
    """A folder where the system refuses to create a file."""
    folder = tmp_path / "protected"
    folder.mkdir()
    if os.name == "nt":
        everyone = "*S-1-1-0"
        _icacls(folder, "/deny", f"{everyone}:(WD,AD)")  # new files, new folders
        yield folder
        _icacls(folder, "/remove:d", everyone)
    elif os.geteuid() == 0:
        pytest.skip("root can write everywhere")
    else:
        folder.chmod(0o500)
        yield folder
        folder.chmod(0o700)


def _icacls(folder: Path, *arguments: str) -> None:
    subprocess.run(["icacls", str(folder), *arguments], check=True, capture_output=True)
