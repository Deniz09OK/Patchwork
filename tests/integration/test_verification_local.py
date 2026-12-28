"""Vérification de propriété contre de vrais serveurs HTTP locaux (aucune cible tierce)."""

import asyncio
import functools
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from typer.testing import CliRunner

import patchwork.cli as cli
from patchwork.cli import app
from patchwork.safety.ownership import ChallengeStore, Origin, OwnershipMethod
from patchwork.safety.verification import FILE_PATH, Outcome, VerificationRefused, verify_ownership

pytestmark = pytest.mark.integration

runner = CliRunner()
TOKEN = "L0cal-" + "C" * 37


class Site(ThreadingHTTPServer):
    """Serveur local qui enregistre chaque chemin demandé."""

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
        route = site.routes.get(self.path)
        if route is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        route(self)


def text(
    body: bytes, status: int = 200, headers: dict[str, str] | None = None
) -> Callable[[BaseHTTPRequestHandler], None]:
    def reply(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(status)
        for name, value in (headers or {}).items():
            handler.send_header(name, value)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    return reply


def redirect(location: str) -> Callable[[BaseHTTPRequestHandler], None]:
    def reply(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(302)
        handler.send_header("Location", location)
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    return reply


def truncated(handler: BaseHTTPRequestHandler) -> None:
    handler.send_response(200)
    handler.send_header("Content-Length", "500")
    handler.end_headers()
    handler.wfile.write(TOKEN.encode())  # puis la connexion se ferme : réponse tronquée
    handler.close_connection = True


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


def store_for(tmp_path, site: Site) -> ChallengeStore:
    store = ChallengeStore(tmp_path / "challenges.json", token_factory=lambda: TOKEN)
    store.issue(Origin.parse(site.origin))
    return store


def check(store: ChallengeStore, site: Site):
    return asyncio.run(
        verify_ownership(
            store, Origin.parse(site.origin), allow_private=True, exempt_loopback=False
        )
    )


def page(meta: str) -> bytes:
    return f"<html><head>{meta}</head><body></body></html>".encode()


def test_a_published_file_is_verified_with_one_real_request(tmp_path) -> None:
    with serve({FILE_PATH: text(TOKEN.encode())}) as site:
        proof = check(store_for(tmp_path, site), site)

    assert proof.method is OwnershipMethod.WELL_KNOWN
    assert proof.pinned_addresses == ("127.0.0.1",)
    assert site.hits == [FILE_PATH]


def test_a_meta_tag_is_verified_with_two_real_requests(tmp_path) -> None:
    tag = f'<meta name="patchwork-verify" content="{TOKEN}">'
    with serve({"/": text(page(tag))}) as site:
        proof = check(store_for(tmp_path, site), site)

    assert proof.method is OwnershipMethod.META
    assert site.hits == [FILE_PATH, "/"]


def test_nothing_published_is_refused_after_two_real_requests(tmp_path) -> None:
    with serve({}) as site, pytest.raises(VerificationRefused):
        check(store_for(tmp_path, site), site)

    assert site.hits == [FILE_PATH, "/"]


def test_a_redirect_to_another_origin_is_refused_and_never_followed(tmp_path) -> None:
    with serve({FILE_PATH: text(TOKEN.encode())}) as elsewhere:
        trap = f"{elsewhere.origin}{FILE_PATH}"
        with serve({FILE_PATH: redirect(trap), "/": redirect(trap)}) as site:
            with pytest.raises(VerificationRefused) as error:
                check(store_for(tmp_path, site), site)

    assert [outcome for _, outcome in error.value.attempts] == [Outcome.REDIRECT_CROSS_ORIGIN] * 2
    assert elsewhere.hits == []  # la destination n'a jamais été contactée


def test_a_same_origin_redirect_is_not_followed(tmp_path) -> None:
    with serve({FILE_PATH: redirect("/ailleurs"), "/ailleurs": text(TOKEN.encode())}) as site:
        with pytest.raises(VerificationRefused):
            check(store_for(tmp_path, site), site)

    assert "/ailleurs" not in site.hits


def test_oversized_and_truncated_bodies_are_refused(tmp_path) -> None:
    with serve({FILE_PATH: text(b"x" * 5000), "/": truncated}) as site:
        with pytest.raises(VerificationRefused) as error:
            check(store_for(tmp_path, site), site)

    assert [outcome for _, outcome in error.value.attempts] == [Outcome.TOO_LARGE, Outcome.ERROR]
    assert site.hits == [FILE_PATH, "/"]  # aucune nouvelle tentative


def test_the_cli_exempts_loopback_without_any_request(tmp_path) -> None:
    with serve({FILE_PATH: text(TOKEN.encode())}) as site:
        result = runner.invoke(
            app, ["verify", site.origin, "--check", "--i-am-authorized", "--allow-private"]
        )

    assert result.exit_code == 0
    assert "loopback_exempt" in result.output
    assert site.hits == []


@pytest.mark.parametrize(
    ("before", "headers", "reason"),
    [
        ("<p>text</p>", {}, "tag found outside the <head> element"),
        ("", {"Content-Type": "text/plain"}, "response not shown as an HTML page"),
        ("", {"Content-Disposition": "attachment"}, "response not shown as an HTML page"),
    ],
)
def test_the_cli_advises_the_file_when_the_tag_proves_nothing(
    monkeypatch, before, headers, reason
) -> None:
    remote = functools.partial(verify_ownership, exempt_loopback=False)
    monkeypatch.setattr(cli, "verify_ownership", remote)
    tag = f'<meta name="patchwork-verify" content="{TOKEN}">'
    with serve({"/": text(page(before + tag), headers=headers)}) as site:
        store = ChallengeStore(cli.CHALLENGE_PATH, token_factory=lambda: TOKEN)
        store.issue(Origin.parse(site.origin))
        result = runner.invoke(
            app, ["verify", site.origin, "--check", "--i-am-authorized", "--allow-private"]
        )

    assert result.exit_code == 2, result.output
    assert reason in result.output
    assert f"Publish the file {FILE_PATH} instead of the tag." in result.output
    assert (TOKEN in result.output) is False
    assert site.hits == [FILE_PATH, "/"]


def test_the_cli_without_authorization_sends_nothing(tmp_path) -> None:
    with serve({FILE_PATH: text(TOKEN.encode())}) as site:
        result = runner.invoke(app, ["verify", site.origin, "--check", "--allow-private"])

    assert result.exit_code == 2
    assert site.hits == []
    assert cli.CHALLENGE_PATH.exists() is False
