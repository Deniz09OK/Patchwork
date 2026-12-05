"""Sondes actives contre de vrais serveurs HTTP locaux (aucune cible tierce)."""

import asyncio
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from typer.testing import CliRunner

from patchwork.cli import app
from patchwork.safety.errors import ProbesHaltedError, RepeatedThrottleError, RequestBudgetError
from patchwork.safety.ownership import ChallengeStore, Origin
from patchwork.safety.probes import PROBE_PATHS, ActiveProbeClient, ProbeId
from patchwork.safety.verification import verify_ownership

pytestmark = pytest.mark.integration

runner = CliRunner()


class Site(ThreadingHTTPServer):
    def __init__(self, routes: dict[str, Callable[[BaseHTTPRequestHandler], None]]) -> None:
        self.routes = routes
        self.hits: list[str] = []
        super().__init__(("127.0.0.1", 0), Handler)

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:
        return

    def do_GET(self) -> None:
        site: Site = self.server  # type: ignore[assignment]
        site.hits.append(self.path)
        route = site.routes.get(self.path.split("?")[0])
        if route is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        route(self)


def reply(
    status: int, body: bytes = b"", **headers: str
) -> Callable[[BaseHTTPRequestHandler], None]:
    def send(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(status)
        for name, value in headers.items():
            handler.send_header(name.replace("_", "-"), value)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    return send


@contextmanager
def serve(routes: dict[str, Callable[[BaseHTTPRequestHandler], None]]) -> Iterator[Site]:
    site = Site(routes)
    thread = threading.Thread(target=site.serve_forever, daemon=True)
    thread.start()
    try:
        yield site
    finally:
        site.shutdown()
        site.server_close()
        thread.join(timeout=5)


async def no_sleep(delay: float) -> None:
    return None


async def exercise(site: Site, action):
    """Obtient une vraie preuve (exemption loopback) puis exécute ``action(client)``."""
    store = ChallengeStore.__new__(ChallengeStore)  # inutile pour le loopback : jamais lu
    proof = await verify_ownership(store, Origin.parse(site.origin), allow_private=True)
    async with ActiveProbeClient(proof, allow_private=True, sleeper=no_sleep) as client:
        return await action(client)


def test_the_three_probes_hit_exactly_their_fixed_paths() -> None:
    routes = {
        "/.git/HEAD": reply(200, b"ref: refs/heads/main\n"),
        "/server-status": reply(403),
        "/": reply(200, b"<html>accueil</html>"),
    }

    async def run(client: ActiveProbeClient):
        return [await client.probe(probe) for probe in ProbeId]

    with serve(routes) as site:
        responses = asyncio.run(exercise(site, run))

    assert site.hits == [PROBE_PATHS[probe] for probe in ProbeId]
    assert [response.status_code for response in responses] == [200, 403, 200]
    assert responses[0].content == b"ref: refs/heads/main\n"


def test_a_redirect_is_not_followed_and_its_destination_never_contacted() -> None:
    with serve({"/.git/HEAD": reply(200, b"secret")}) as elsewhere:
        trap = f"{elsewhere.origin}/.git/HEAD"
        routes = {"/.git/HEAD": reply(302, Location=trap), "/": reply(301, Location="/autre")}

        async def run(client: ActiveProbeClient):
            return [
                await client.probe(ProbeId.GIT_HEAD),
                await client.probe(ProbeId.DIRECTORY_LISTING),
            ]

        with serve(routes) as site:
            responses = asyncio.run(exercise(site, run))

    assert [response.status_code for response in responses] == [302, 301]
    assert elsewhere.hits == []
    assert site.hits == ["/.git/HEAD", "/"]


def test_an_oversized_body_is_truncated_to_four_kibibytes() -> None:
    async def run(client: ActiveProbeClient):
        return await client.probe(ProbeId.DIRECTORY_LISTING)

    with serve({"/": reply(200, b"Z" * 100_000)}) as site:
        response = asyncio.run(exercise(site, run))

    assert len(response.content) == 4096 and response.truncated is True


def test_throttling_stops_after_three_requests_and_halts_the_probes() -> None:
    async def run(client: ActiveProbeClient):
        with pytest.raises(RepeatedThrottleError):
            await client.probe(ProbeId.GIT_HEAD)
        with pytest.raises(ProbesHaltedError):
            await client.probe(ProbeId.SERVER_STATUS)

    with serve({"/.git/HEAD": reply(429, Retry_After="0")}) as site:
        asyncio.run(exercise(site, run))

    assert site.hits == ["/.git/HEAD"] * 3


def test_the_budget_of_twelve_requests_holds_against_a_real_server() -> None:
    async def run(client: ActiveProbeClient):
        for _ in range(12):
            await client.probe(ProbeId.SERVER_STATUS)
        with pytest.raises(RequestBudgetError):
            await client.probe(ProbeId.SERVER_STATUS)

    with serve({"/server-status": reply(404)}) as site:
        asyncio.run(exercise(site, run))

    assert len(site.hits) == 12


def test_a_cut_response_halts_the_probes() -> None:
    def cut(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(200)
        handler.send_header("Content-Length", "500")
        handler.end_headers()
        handler.wfile.write(b"debut")
        handler.close_connection = True

    async def run(client: ActiveProbeClient):
        with pytest.raises(httpx.HTTPError):
            await client.probe(ProbeId.GIT_HEAD)
        with pytest.raises(ProbesHaltedError):
            await client.probe(ProbeId.DIRECTORY_LISTING)

    with serve({"/.git/HEAD": cut}) as site:
        asyncio.run(exercise(site, run))

    assert site.hits == ["/.git/HEAD"]


def test_a_passive_scan_never_sends_a_probe_path(monkeypatch) -> None:
    def forbidden(*args, **kwargs):
        raise AssertionError("le scan passif ne doit jamais créer de client de sondes")

    monkeypatch.setattr(ActiveProbeClient, "__init__", forbidden)
    page = b"<html><head></head><body><a href='/a'>a</a></body></html>"
    routes = {"/": reply(200, page), "/a": reply(200, b"<html></html>")}

    with serve(routes) as site:
        result = runner.invoke(app, ["scan", site.origin, "--i-am-authorized", "--allow-private"])

    assert result.exit_code in {0, 1}
    assert set(site.hits) <= {"/", "/a", "/robots.txt"}
    assert not {"/.git/HEAD", "/server-status"} & set(site.hits)
