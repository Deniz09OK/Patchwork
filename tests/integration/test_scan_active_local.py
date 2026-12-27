"""`patchwork scan --mode active-safe` de bout en bout : laboratoire local, aucune cible tierce.

Tout se passe sur 127.0.0.1 (serveurs HTTP locaux réels). Aucune résolution DNS n'est possible :
``socket.getaddrinfo`` échoue pour tout nom d'hôte. Les requêtes reçues par chaque serveur sont
enregistrées pour vérifier qui a été contacté, quand et avec quoi.
"""

import functools
import json
import re
import socket
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
from jsonschema import Draft202012Validator
from typer.testing import CliRunner

import patchwork.cli as cli
from patchwork.active import run_probes
from patchwork.cli import app
from patchwork.report.export import schema_path
from patchwork.safety.catalog import ProbeId
from patchwork.safety.ownership import ChallengeStore, Origin
from patchwork.safety.probes import PROBE_BODY_LIMIT_BYTES, ActiveProbeClient
from patchwork.safety.verification import FILE_PATH, verify_ownership
from tests.fakes import give_up_on_sections

pytestmark = pytest.mark.integration

runner = CliRunner()
TOKEN = "Lab-T0k3n-" + "Z" * 33
SECRET = "S3CR3T-BRANCH"
LISTED = "S3CR3T-FILE"
PROBE_PATHS = {"/.git/HEAD", "/server-status"}
NAMES = ("patchwork-report.json", "patchwork-report.md", "patchwork-report.html")
LISTINGS = Path(__file__).parents[1] / "fixtures" / "listings"

GIT_HEAD = f"ref: refs/heads/{SECRET}\n".encode()
STATUS_PAGE = (
    "<html><head><title>Apache Status</title></head><body>"
    f"<h1>Apache Server Status for {SECRET}.lab (via 127.0.0.1)</h1></body></html>"
).encode()
APP_PAGE = b'<html><head><title>Accueil</title></head><body><a href="/a">a</a></body></html>'


def listing(meta: str = "") -> bytes:
    return (
        f"<html><head><title>Index of /</title>{meta}</head><body><h1>Index of /</h1><pre>"
        f'<a href="../">../</a><a href="{LISTED}.sql">{LISTED}.sql</a></pre></body></html>'
    ).encode()


def page_with_meta(token: str) -> bytes:
    meta = f'<meta name="patchwork-verify" content="{token}">'
    return f"<html><head><title>Accueil</title>{meta}</head><body></body></html>".encode()


Route = Callable[[BaseHTTPRequestHandler], None]


class Lab(ThreadingHTTPServer):
    """Serveur local qui journalise chaque requête (méthode, chemin complet)."""

    def __init__(self, routes: dict[str, Route]) -> None:
        self.routes = routes
        self.hits: list[str] = []
        self.methods: set[str] = set()
        super().__init__(("127.0.0.1", 0), Handler)

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    def paths(self) -> list[str]:
        return [hit.split("?")[0] for hit in self.hits]


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx/1.18.0"
    sys_version = ""

    def log_message(self, *args) -> None:
        return

    def do_GET(self) -> None:
        lab: Lab = self.server  # type: ignore[assignment]
        lab.hits.append(self.path)
        lab.methods.add("GET")
        route = lab.routes.get(self.path.split("?")[0])
        if route is None:
            reply(404)(self)
        else:
            route(self)

    def do_HEAD(self) -> None:
        lab: Lab = self.server  # type: ignore[assignment]
        lab.hits.append(self.path)
        lab.methods.add("HEAD")
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


def reply(status: int, body: bytes = b"", **headers: str) -> Route:
    def send(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(status)
        for name, value in headers.items():
            handler.send_header(name.replace("_", "-"), value)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    return send


def html(body: bytes) -> Route:
    return reply(200, body, Content_Type="text/html")


@contextmanager
def serve(routes: dict[str, Route]) -> Iterator[Lab]:
    lab = Lab(routes)
    thread = threading.Thread(target=lab.serve_forever, daemon=True)
    thread.start()
    try:
        yield lab
    finally:
        lab.shutdown()
        lab.server_close()
        thread.join(timeout=5)


def exposed_routes(**overrides: Route) -> dict[str, Route]:
    return {
        "/": html(listing()),
        "/.git/HEAD": reply(200, GIT_HEAD),
        "/server-status": html(STATUS_PAGE),
        **overrides,
    }


def clean_routes(**overrides: Route) -> dict[str, Route]:
    return {"/": html(APP_PAGE), "/a": html(b"<html><body>a</body></html>"), **overrides}


@pytest.fixture(autouse=True)
def no_public_network(monkeypatch) -> None:
    """Aucun nom d'hôte ne se résout : seuls les littéraux IP du laboratoire sont joignables."""
    real = socket.getaddrinfo

    def only_literals(host, *args, **kwargs):
        if not re.fullmatch(r"[0-9.:]+", str(host)):
            raise AssertionError(f"résolution DNS interdite pendant les tests : {host!r}")
        return real(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", only_literals)


@pytest.fixture
def real_verification(monkeypatch) -> None:
    """Désactive l'exemption loopback pour exercer la vérification par le réseau local."""
    monkeypatch.setattr(
        cli, "verify_ownership", functools.partial(verify_ownership, exempt_loopback=False)
    )


def challenge(lab: Lab, *, clock: Callable[[], datetime] | None = None) -> None:
    store = ChallengeStore(
        cli.CHALLENGE_PATH, token_factory=lambda: TOKEN, **({"clock": clock} if clock else {})
    )
    store.issue(Origin.parse(lab.origin))


def scan(lab: Lab, *extra: str, output: Path | None = None, mode: str = "active-safe"):
    arguments = ["scan", lab.origin, "--i-am-authorized", "--allow-private", "--mode", mode]
    arguments += ["--max-pages", "3", *extra]
    if output is not None:
        arguments += ["--format", "json", "--format", "markdown", "--format", "html"]
        arguments += ["--output", str(output)]
    return runner.invoke(app, arguments)


def artefacts(result, output: Path) -> list[str]:
    texts = [result.stdout, result.stderr]
    texts += [
        (output / name).read_text(encoding="utf-8") for name in NAMES if (output / name).exists()
    ]
    return texts


def report(output: Path) -> dict:
    return json.loads((output / NAMES[0]).read_text(encoding="utf-8"))


def probe_hits(lab: Lab) -> list[str]:
    return [hit for hit in lab.paths() if hit in PROBE_PATHS]


# --- Mode passif par défaut ---


def test_the_default_mode_is_passive_and_never_touches_the_probe_catalogue(monkeypatch, tmp_path):
    def forbidden(*args, **kwargs):
        raise AssertionError("le scan passif ne doit jamais créer de client de sondes")

    monkeypatch.setattr(ActiveProbeClient, "__init__", forbidden)
    with serve(exposed_routes()) as lab:
        result = runner.invoke(
            app,
            ["scan", lab.origin, "--i-am-authorized", "--allow-private", "--format", "json",
             "--output", str(tmp_path)],
        )  # fmt: skip

    assert result.exit_code == 0, result.output
    assert not set(lab.paths()) & PROBE_PATHS
    assert FILE_PATH not in lab.paths()  # aucune vérification de propriété non plus
    data = report(tmp_path)
    assert data["scan"]["mode"] == "passive"
    assert data["ownership"]["status"] == "not_requested"
    assert data["probes"] == {"status": "not_requested", "max_requests": None, "results": []}
    assert "Probe" not in result.stdout


def test_an_explicit_passive_mode_behaves_like_the_default() -> None:
    with serve(exposed_routes()) as lab:
        result = scan(lab, mode="passive")

    assert result.exit_code == 0 and not set(lab.paths()) & PROBE_PATHS


def test_fail_on_exposure_needs_the_active_mode() -> None:
    with serve(exposed_routes()) as lab:
        result = scan(lab, "--fail-on-exposure", mode="passive")

    assert result.exit_code == 2 and lab.hits == []
    assert "--mode active-safe" in result.output


# --- Sans autorisation ni preuve ---


def test_active_mode_without_authorization_sends_nothing() -> None:
    with serve(exposed_routes()) as lab:
        result = runner.invoke(
            app, ["scan", lab.origin, "--allow-private", "--mode", "active-safe"]
        )

    assert result.exit_code == 2 and lab.hits == []


def test_without_a_challenge_nothing_is_sent_and_no_probe_runs(real_verification) -> None:
    with serve(exposed_routes()) as lab:
        result = scan(lab)

    assert result.exit_code == 2 and lab.hits == []
    assert "no valid challenge" in result.output


def test_a_wrong_token_allows_only_the_two_verification_requests(
    real_verification, tmp_path
) -> None:
    with serve(exposed_routes(**{FILE_PATH: reply(200, b"jeton-incorrect")})) as lab:
        challenge(lab)
        result = scan(lab, output=tmp_path)

    assert result.exit_code == 2
    assert lab.paths() == [FILE_PATH, "/"]  # fichier puis page d'accueil : rien d'autre
    assert not list(tmp_path.iterdir())  # aucun rapport : le scan n'a pas eu lieu
    assert TOKEN not in result.output


def test_an_expired_challenge_sends_nothing(real_verification) -> None:
    past = lambda: datetime.now(UTC) - timedelta(days=2)  # noqa: E731
    with serve(exposed_routes(**{FILE_PATH: reply(200, TOKEN.encode())})) as lab:
        challenge(lab, clock=past)
        result = scan(lab)

    assert result.exit_code == 2 and lab.hits == []


def test_a_private_non_loopback_target_is_refused_without_a_proof(monkeypatch) -> None:
    async def forbidden(*args, **kwargs):
        raise AssertionError("aucune requête ne doit être envoyée")

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", forbidden)
    for extra in (["--allow-private"], []):
        result = runner.invoke(
            app,
            ["scan", "http://10.0.0.5:8080", "--i-am-authorized", "--mode", "active-safe", *extra],
        )
        assert result.exit_code == 2, result.output
    refused = runner.invoke(
        app,
        [
            "scan",
            "http://10.0.0.5",
            "--i-am-authorized",
            "--allow-private",
            "--mode",
            "active-safe",
        ],
    )
    assert refused.exit_code == 2 and "no valid challenge" in refused.output


def test_loopback_still_requires_allow_private() -> None:
    with serve(exposed_routes()) as lab:
        result = runner.invoke(
            app, ["scan", lab.origin, "--i-am-authorized", "--mode", "active-safe"]
        )

    assert result.exit_code == 2 and lab.hits == []
    assert "--allow-private" in result.output


# --- Preuves valides ---


def test_a_well_known_proof_is_followed_by_recon_then_probes(real_verification, tmp_path) -> None:
    with serve(exposed_routes(**{FILE_PATH: reply(200, TOKEN.encode())})) as lab:
        challenge(lab)
        result = scan(lab, output=tmp_path)

    assert result.exit_code == 0, result.output
    paths = lab.paths()
    assert (
        paths[0] == FILE_PATH and paths.count(FILE_PATH) == 1
    )  # une seule requête de vérification
    assert paths[-3:] == ["/.git/HEAD", "/server-status", "/"]  # les sondes viennent en dernier
    assert paths[1:-3] and all(
        p not in PROBE_PATHS for p in paths[1:-3]
    )  # reconnaissance au milieu
    assert lab.methods <= {"GET", "HEAD"}
    assert all("?" not in hit for hit in lab.hits[-3:])
    data = report(tmp_path)
    assert data["ownership"]["status"] == "verified" and data["ownership"]["method"] == "well-known"
    assert (
        data["ownership"]["challenge_fingerprint"]
        == ChallengeStore(cli.CHALLENGE_PATH).get(Origin.parse(lab.origin)).fingerprint
    )


def test_a_meta_proof_needs_the_file_check_first(real_verification, tmp_path) -> None:
    routes = exposed_routes(
        **{"/": html(listing(f'<meta name="patchwork-verify" content="{TOKEN}">'))}
    )
    with serve(routes) as lab:
        challenge(lab)
        result = scan(lab, output=tmp_path)

    assert result.exit_code == 0, result.output
    assert lab.paths()[:2] == [FILE_PATH, "/"]
    assert report(tmp_path)["ownership"]["method"] == "meta"


def test_loopback_is_exempt_from_the_proof_but_not_from_allow_private(tmp_path) -> None:
    with serve(exposed_routes()) as lab:
        result = scan(lab, output=tmp_path)

    assert result.exit_code == 0, result.output
    assert FILE_PATH not in lab.paths()  # aucune requête de vérification
    data = report(tmp_path)
    assert data["ownership"]["status"] == "loopback_exempt"
    assert data["ownership"]["challenge_fingerprint"] is None
    assert data["scan"]["mode"] == "active-safe"


# --- Laboratoire exposé ---


def test_an_exposed_lab_reports_three_confirmed_exposures_without_changing_the_exit_code(tmp_path):
    with serve(exposed_routes()) as lab:
        result = scan(lab, output=tmp_path)

    assert result.exit_code == 0, result.output  # une exposition seule ne change pas le code
    data = report(tmp_path)
    probes = {item["id"]: item for item in data["probes"]["results"]}
    assert data["probes"]["status"] == "completed"
    assert {key: probes[key]["outcome"] for key in probes} == {
        "git-head": "exposed",
        "server-status": "exposed",
        "directory-listing": "exposed",
    }
    assert probes["git-head"]["signature"] == "git-head-ref"
    assert probes["server-status"]["signature"] == "apache-server-status"
    assert probes["directory-listing"]["signature"] == "directory-listing-nginx"
    for item in probes.values():
        assert item["confidence"] == "confirmed"
        assert item["remediation"]["match"] == "config" and item["remediation"]["steps"]
        assert item["editorial_severity"]["level"] == "info"
    assert data["data_quality"]["probes"]["complete"] is True
    Draft202012Validator(json.loads(schema_path().read_bytes())).validate(data)
    assert "Probe git-head — exposed" in result.stdout


def test_fail_on_exposure_returns_1_only_when_asked_and_an_exposure_is_confirmed(tmp_path) -> None:
    with serve(exposed_routes()) as lab:
        flagged = scan(lab, "--fail-on-exposure", output=tmp_path)
    with serve(clean_routes()) as clean:
        unflagged = scan(clean, "--fail-on-exposure")
        plain = scan(clean)

    assert flagged.exit_code == 1 and (tmp_path / NAMES[0]).exists()  # rapport écrit malgré le 1
    assert unflagged.exit_code == 0 and plain.exit_code == 0


@pytest.mark.parametrize(
    "name", ["apache-list", "apache-without-sorting", "apache-table-without-sorting"]
)
def test_a_real_listing_of_apache_without_sort_links_is_reported(tmp_path, name) -> None:
    page = (LISTINGS / f"{name}.html").read_bytes()
    listed = reply(200, page, Content_Type="text/html;charset=ISO-8859-1")
    with serve(clean_routes(**{"/": listed})) as lab:
        result = scan(lab, "--fail-on-exposure", output=tmp_path)

    assert result.exit_code == 1, result.output
    assert "Probe directory-listing — exposed" in result.stdout
    probes = {item["id"]: item for item in report(tmp_path)["probes"]["results"]}
    assert probes["directory-listing"]["signature"] == "directory-listing-apache"
    assert probes["directory-listing"]["remediation"]["match"] == "config"
    assert not any(
        "two words" in text or "it's.txt" in text for text in artefacts(result, tmp_path)
    )


def test_a_clean_lab_reports_not_exposed_with_the_right_reasons(tmp_path) -> None:
    with serve(clean_routes()) as lab:
        result = scan(lab, output=tmp_path)

    probes = {item["id"]: item for item in report(tmp_path)["probes"]["results"]}
    assert result.exit_code == 0
    assert probes["git-head"]["reason"] == "not_found" and probes["git-head"]["status_code"] == 404
    assert probes["directory-listing"]["outcome"] == "not_exposed"
    assert probes["directory-listing"]["reason"] == "signature_absent"
    assert all(item["remediation"] is None for item in probes.values())


# --- Home page longer than what a probe reads ---


def long_page(title: str) -> bytes:
    text = "<p>An ordinary paragraph.</p>" * 400
    return f"<html><head><title>{title}</title></head><body>{text}</body></html>".encode()


def test_an_ordinary_long_home_page_does_not_make_the_scan_partial(tmp_path) -> None:
    page = long_page("Home")
    assert len(page) > PROBE_BODY_LIMIT_BYTES
    with serve(clean_routes(**{"/": html(page), "/server-status": html(page)})) as lab:
        result = scan(lab, "--fail-on-exposure", output=tmp_path)

    assert result.exit_code == 0, result.output
    data = report(tmp_path)
    assert data["probes"]["status"] == "completed"
    assert data["data_quality"]["probes"]["complete"] is True
    for item in data["probes"]["results"][1:]:  # server-status and directory-listing
        assert (item["outcome"], item["reason"], item["confidence"], item["truncated"]) == (
            "not_exposed",
            "signature_absent",
            "possible",
            True,
        )
    Draft202012Validator(json.loads(schema_path().read_bytes())).validate(data)
    assert "no conclusion" not in result.stderr


def test_a_long_page_with_the_title_of_a_listing_still_makes_the_scan_partial(tmp_path) -> None:
    with serve(clean_routes(**{"/": html(long_page("Index of /"))})) as lab:
        result = scan(lab, output=tmp_path)

    assert result.exit_code == 3, result.output
    item = report(tmp_path)["probes"]["results"][2]
    assert (item["outcome"], item["reason"]) == ("inconclusive", "truncated")


# --- Page with a malformed section ---


@pytest.mark.parametrize("mode", ["passive", "active-safe"])
def test_a_malformed_section_does_not_stop_the_scan(monkeypatch, tmp_path, mode) -> None:
    give_up_on_sections(monkeypatch)
    page = b'<![ x]><html><head><title>Home</title></head><body><![ x]><a href="/a">a</a></body>'
    with serve(clean_routes(**{"/": html(page), "/server-status": html(page)})) as lab:
        result = scan(lab, output=tmp_path, mode=mode)

    assert result.exit_code == 0, result.output
    assert "/a" in lab.paths()  # the link that follows the sections is still found
    probes = report(tmp_path)["probes"]["results"]
    assert [item["outcome"] for item in probes] == ["not_exposed"] * (3 if mode != "passive" else 0)


# --- Redirection, incidents ---


def test_a_redirect_to_another_target_is_never_contacted(tmp_path) -> None:
    with serve({"/.git/HEAD": reply(200, GIT_HEAD)}) as second:
        trap = f"{second.origin}/.git/HEAD"
        routes = exposed_routes(**{"/.git/HEAD": reply(302, Location=trap)})
        with serve(routes) as lab:
            result = scan(lab, output=tmp_path)

    assert second.hits == []  # la destination n'est jamais contactée
    git = next(item for item in report(tmp_path)["probes"]["results"] if item["id"] == "git-head")
    assert (git["outcome"], git["reason"], git["status_code"]) == (
        "inconclusive",
        "redirect_not_followed",
        302,
    )
    assert result.exit_code == 3  # sonde sans conclusion : résultats partiels


def test_throttling_stops_the_probes_cleanly_and_the_report_is_still_written(tmp_path) -> None:
    routes = exposed_routes(**{"/server-status": reply(503, Retry_After="0")})
    with serve(routes) as lab:
        result = scan(lab, "--fail-on-exposure", output=tmp_path)

    hits = lab.paths()
    assert hits.count("/server-status") == 3  # trois essais puis arrêt
    assert hits[-1] == "/server-status"  # le listing n'a pas été sondé après l'arrêt
    assert result.exit_code == 3  # le code 3 l'emporte sur --fail-on-exposure
    data = report(tmp_path)
    results = {item["id"]: item for item in data["probes"]["results"]}
    assert results["git-head"]["outcome"] == "exposed"
    assert results["server-status"]["reason"] == "probe_failed"
    assert results["directory-listing"]["reason"] == "probes_halted"
    assert data["probes"]["status"] == "partial"
    assert data["data_quality"]["probes"]["halted"] is True
    assert "not_exposed" not in json.dumps(data["probes"])
    assert "rate limiting" in result.stderr


def test_a_server_error_is_an_error_not_a_clean_result(tmp_path) -> None:
    routes = exposed_routes(**{"/.git/HEAD": reply(500)})
    with serve(routes) as lab:
        result = scan(lab, output=tmp_path)

    git = report(tmp_path)["probes"]["results"][0]
    assert (git["outcome"], git["reason"]) == ("error", "server_error")
    assert result.exit_code == 3


def test_exit_code_priorities(tmp_path) -> None:
    exposed_only = exposed_routes()
    incomplete = exposed_routes(**{"/server-status": reply(500)})
    with serve(exposed_only) as a, serve(incomplete) as b, serve(clean_routes()) as c:
        codes = {
            "exposure, no flag": scan(a).exit_code,
            "exposure, flag": scan(a, "--fail-on-exposure").exit_code,
            "incomplete, no flag": scan(b).exit_code,
            "incomplete + exposure, flag": scan(b, "--fail-on-exposure").exit_code,
            "clean, flag": scan(c, "--fail-on-exposure").exit_code,
            "usage error": scan(c, "--fail-on-exposure", mode="passive").exit_code,
        }

    assert codes == {
        "exposure, no flag": 0,
        "exposure, flag": 1,
        "incomplete, no flag": 3,
        "incomplete + exposure, flag": 3,
        "clean, flag": 0,
        "usage error": 2,
    }


# --- Artefacts ---


def test_no_token_full_hash_or_response_content_in_any_artefact(
    real_verification, tmp_path
) -> None:
    with serve(exposed_routes(**{FILE_PATH: reply(200, TOKEN.encode())})) as lab:
        challenge(lab)
        result = scan(lab, output=tmp_path)
        full_hash = ChallengeStore(cli.CHALLENGE_PATH).get(Origin.parse(lab.origin)).token_sha256

    assert result.exit_code == 0, result.output
    for text in artefacts(result, tmp_path):
        assert (TOKEN in text) is False
        assert (full_hash in text) is False
        assert re.search(r"[0-9a-f]{64}", text) is None
        assert (SECRET in text) is False  # ni nom de branche Git, ni hôte de la page d'état
    # Le fichier listé n'est jamais repris par les sondes. (Le crawler passif, lui, suit le lien :
    # son URL figure parmi les pages non explorées, comme avant ce changement.)
    data = report(tmp_path)
    assert LISTED not in json.dumps(data["probes"]) + json.dumps(data["ownership"])
    markdown = (tmp_path / NAMES[1]).read_text(encoding="utf-8")
    section = markdown.split("## Active probes")[1].split("## Detected components")[0]
    assert LISTED not in section


def test_json_markdown_and_html_agree_on_the_probe_results(tmp_path) -> None:
    routes = exposed_routes(**{"/server-status": reply(404)})
    with serve(routes) as lab:
        scan(lab, output=tmp_path)

    data = report(tmp_path)
    markdown = (tmp_path / NAMES[1]).read_text(encoding="utf-8")
    page = (tmp_path / NAMES[2]).read_text(encoding="utf-8")
    assert data["scan"]["mode"] == "active-safe"
    assert markdown.count("**EXPOSED**") == 2 and markdown.count("**not exposed**") == 1
    assert page.count(">EXPOSED<") == 2 and page.count(">not exposed<") == 1
    assert "Proof of ownership" in markdown and "Active probes" in page
    assert "- Mode: active-safe" in markdown


# --- Exécuteur de sondes ---


def test_the_runner_uses_the_proof_addresses_only_and_covers_the_whole_catalogue() -> None:
    import asyncio

    with serve(exposed_routes()) as lab:
        proof = asyncio.run(
            verify_ownership(
                ChallengeStore(cli.CHALLENGE_PATH), Origin.parse(lab.origin), allow_private=True
            )
        )
        run = asyncio.run(run_probes(proof, allow_private=True))

    assert [item.probe_id for item in run.results] == list(ProbeId)
    assert len(run.exposed) == 3 and not run.incomplete and run.problems == ()
    assert lab.paths() == ["/.git/HEAD", "/server-status", "/"]
