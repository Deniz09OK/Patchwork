"""A target that cannot be read: the scan and the verification say why.

Each target is a real local server that counts its connections. Its certificate, its redirects and
its pages hold a marker that must not appear anywhere, on the terminal or in a report.
"""

import contextlib
import datetime as dt
import functools
import socket
import socketserver
import ssl
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest
import trustme
from typer.testing import CliRunner

import patchwork.cli as cli
from patchwork.config import ScanLimits
from patchwork.remediation.engine import RemediationEngine
from patchwork.report.model import Report
from patchwork.safety.client import TargetClient
from patchwork.safety.errors import RepeatedConnectionError, TLSRefusedError
from patchwork.safety.ownership import ChallengeStore, Origin
from patchwork.safety.policy import HostResolver
from patchwork.safety.rate_limiter import AsyncRateLimiter
from patchwork.safety.verification import verify_ownership
from tests.fakes import FakeResolver, RecordingSleeper

pytestmark = pytest.mark.integration

MARKER = "zq7Marker"
HOSTILE = {
    "common_name": "zq7Marker<b>",
    "organization_name": "zq7Marker\x1b[31m",
    "organization_unit_name": "zq7Marker",
}
NOW, DAY = dt.datetime.now(dt.UTC), dt.timedelta(days=1)
NAME, ADDRESS = "lab.test", "127.0.0.1"


def http(status: str, body: str = "", *headers: str) -> bytes:
    lines = [f"HTTP/1.1 {status}", "Content-Type: text/html", *headers, "Connection: close"]
    return "\r\n".join([*lines, f"Content-Length: {len(body)}", "", body]).encode()


def redirect(location: str) -> bytes:
    return http("302 Found", "", f"Location: {location}")


OK, NOT_FOUND = http("200 OK"), http("404 Not Found")
TRUSTED, UNKNOWN = trustme.CA(), trustme.CA()
CHILD = TRUSTED.create_child_ca()
Behaviour = Callable[["Connection"], None]


def context_of(chain: list[trustme.Blob], key: trustme.Blob) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    whole = trustme.Blob(b"".join(blob.bytes() for blob in chain))
    with key.tempfile() as private, whole.tempfile() as certificates:
        context.load_cert_chain(certificates, private)
    return context


def certificate(
    ca: trustme.CA, *names: str, whole_chain: bool = True, root: bool = False, **dates: dt.datetime
) -> ssl.SSLContext:
    leaf = ca.issue_cert(*(names or (NAME, ADDRESS, "zq7marker.example")), **HOSTILE, **dates)
    chain = leaf.cert_chain_pems if whole_chain else leaf.cert_chain_pems[:1]
    return context_of([*chain, *([ca.cert_pem] if root else [])], leaf.private_key_pem)


def with_settings(context: ssl.SSLContext, **settings: object) -> ssl.SSLContext:
    for name, value in settings.items():
        setattr(context, name, value)
    return context


UNKNOWN_AUTHORITY = (
    "The certificate of the target comes from an unknown authority, or its chain is incomplete."
)
CERTIFICATES = {
    "expired": (
        NAME,
        certificate(TRUSTED, not_before=NOW - 9 * DAY, not_after=NOW - DAY),
        "The certificate of the target has expired.",
    ),
    "not yet valid": (
        NAME,
        certificate(TRUSTED, not_before=NOW + DAY, not_after=NOW + 9 * DAY),
        "The certificate of the target is not valid yet.",
    ),
    "self-signed": (
        NAME,
        context_of([UNKNOWN.cert_pem], UNKNOWN.private_key_pem),
        "The certificate of the target is self-signed.",
    ),
    "another name": (
        NAME,
        certificate(TRUSTED, "zq7marker.example", ADDRESS),
        "The certificate of the target does not cover this host name.",
    ),
    "another address": (
        ADDRESS,
        certificate(TRUSTED, "zq7marker.example", NAME),
        "The certificate of the target does not cover this IP address.",
    ),
    "unknown authority": (NAME, certificate(UNKNOWN), UNKNOWN_AUTHORITY),
    "unknown authority that is sent": (NAME, certificate(UNKNOWN, root=True), UNKNOWN_AUTHORITY),
    "incomplete chain": (NAME, certificate(CHILD, whole_chain=False), UNKNOWN_AUTHORITY),
}
each_certificate = pytest.mark.parametrize(
    ("host", "context", "sentence"), CERTIFICATES.values(), ids=CERTIFICATES
)


class Connection(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.server.connections += 1
        self.request.settimeout(5)
        try:
            self.server.behaviour(self)
        except OSError:  # refused by the client, as expected
            pass


class Target(socketserver.ThreadingTCPServer):
    """Counts the connections, and the requests that a client sent after its handshake."""

    daemon_threads = True

    def __init__(self, behaviour: Behaviour | ssl.SSLContext) -> None:
        if isinstance(behaviour, ssl.SSLContext):
            behaviour = functools.partial(over_tls, behaviour)
        self.behaviour = behaviour
        self.connections = 0
        self.requests: list[str] = []
        super().__init__((ADDRESS, 0), Connection)

    @property
    def port(self) -> int:
        return self.server_address[1]


def over_tls(
    context: ssl.SSLContext, connection: Connection, pages: dict[str, bytes] | None = None
) -> None:
    with context.wrap_socket(connection.request, server_side=True) as stream:
        received = stream.recv(4096)
        if received:
            path = received.split()[1].decode()
            connection.server.requests.append(path)
            stream.sendall((pages or {}).get(path, OK))


def site(pages: dict[str, bytes], default: bytes = NOT_FOUND) -> Behaviour:
    """A site without TLS. One of the three probes finds an exposed file on it."""
    pages = {"/.git/HEAD": http("200 OK", "ref: refs/heads/main\n"), **pages}

    def behaviour(connection: Connection) -> None:
        path = connection.request.recv(4096).split()[1].decode()
        connection.server.requests.append(path)
        connection.request.sendall(pages.get(path, default))

    return behaviour


def answers(data: bytes) -> Behaviour:
    def behaviour(connection: Connection) -> None:
        connection.request.recv(4096)
        connection.request.sendall(data)

    return behaviour


def cuts(connection: Connection) -> None:
    connection.request.recv(4096)


def stays_silent(connection: Connection) -> None:
    connection.request.recv(4096)
    connection.request.recv(4096)  # until the client gives up


@contextmanager
def serve(behaviour: Behaviour | ssl.SSLContext) -> Iterator[Target]:
    target = Target(behaviour)
    thread = threading.Thread(target=target.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    try:
        yield target
    finally:
        target.shutdown()
        target.server_close()
        thread.join(timeout=5)


@pytest.fixture(scope="module")
def trust() -> ssl.SSLContext:
    """The settings of httpx, with the temporary authority added to the known ones."""
    context = httpx.create_ssl_context()
    TRUSTED.configure_trust(context)
    return context


@pytest.fixture(autouse=True)
def local_target(monkeypatch, trust: ssl.SSLContext) -> None:
    """The host name of the target is local, and no other host is ever resolved.

    The rate of the requests and the delays between two attempts have their own tests.
    """

    async def resolve(self: HostResolver, host: str, port: int) -> tuple[str, ...]:
        assert host in (NAME, ADDRESS)
        return (ADDRESS,)

    async def acquire(self: AsyncRateLimiter) -> None:
        return None

    transport = httpx.AsyncHTTPTransport

    def with_trust(verify: object, **options) -> httpx.AsyncHTTPTransport:
        assert verify is True  # what the command line asks for, whatever the target answers
        return transport(verify=trust, **options)

    monkeypatch.setattr(HostResolver, "resolve", resolve)
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", with_trust)
    monkeypatch.setattr(AsyncRateLimiter, "acquire", acquire)


def run(*arguments: str) -> tuple[int, str, str]:
    result = CliRunner().invoke(cli.app, [*arguments, "--i-am-authorized", "--allow-private"])
    return result.exit_code, result.stderr, result.output


# --- A refused certificate ---------------------------------------------------------------------


@each_certificate
def test_the_scan_names_the_reason_at_the_first_connection(
    tmp_path: Path, caplog, host: str, context: ssl.SSLContext, sentence: str
) -> None:
    caplog.set_level("DEBUG")
    with serve(context) as target:
        origin = f"https://{host}:{target.port}"
        formats = ["--format", "json", "--output", str(tmp_path / "out")]
        code, stderr, output = run("scan", origin, *formats)

    expected = f"Authorization confirmed for {origin}.\nReconnaissance failed: {sentence}\n"
    assert (target.connections, target.requests, code) == (1, [], 3)
    assert output == stderr == expected and not (tmp_path / "out").exists()
    assert MARKER.lower() not in (output + caplog.text).lower()


@pytest.mark.parametrize("command", ["verify", "scan"])
@each_certificate
def test_the_verification_names_the_reason_and_gives_no_proof(
    monkeypatch, host: str, context: ssl.SSLContext, sentence: str, command: str
) -> None:
    monkeypatch.setattr(
        cli, "verify_ownership", functools.partial(verify_ownership, exempt_loopback=False)
    )
    with serve(context) as target:
        origin = f"https://{host}:{target.port}"
        ChallengeStore(cli.CHALLENGE_PATH).issue(Origin.parse(origin))
        options = ["--check"] if command == "verify" else ["--mode", "active-safe"]
        code, stderr, output = run(command, origin, *options)

    assert (target.connections, target.requests, code) == (1, [], 3)
    assert stderr.endswith(f"Could not verify: {sentence}\n")
    assert "proof:" not in output and "verified for" not in output
    assert MARKER.lower() not in output.lower()


def test_a_valid_certificate_is_accepted() -> None:
    """Without this, every test above could pass with a server that never works."""
    with serve(certificate(TRUSTED)) as target:
        code, stderr, output = run("scan", f"https://{NAME}:{target.port}", "--max-pages", "1")

    assert code == 0 and "1 page(s) explored." in output and "failed" not in stderr
    assert target.requests == ["/robots.txt", "/"]


def expires_after(count: int) -> Behaviour:
    """A server that shows an expired certificate from the connection ``count`` + 1."""
    valid, expired = certificate(TRUSTED), CERTIFICATES["expired"][1]
    pages = {"/": http("200 OK", '<a href="/next">next</a>')}

    def behaviour(connection: Connection) -> None:
        context = valid if connection.server.connections <= count else expired
        over_tls(context, connection, pages)

    return behaviour


def test_a_refusal_on_a_linked_page_keeps_the_pages_already_read() -> None:
    with serve(expires_after(2)) as target:
        origin = f"https://{NAME}:{target.port}"
        code, stderr, output = run("scan", origin)

    assert (target.connections, target.requests, code) == (3, ["/robots.txt", "/"], 3)
    assert "1 page(s) explored." in output and "No technology detected." in output
    assert stderr.endswith(
        f"Warning: page not explored {origin}/next: {CERTIFICATES['expired'][2]}\n"
        "Warning: the results are partial.\n"
    )


def test_a_refusal_during_the_probes_is_named() -> None:
    with serve(expires_after(3)) as target:
        options = ["--mode", "active-safe"]
        code, stderr, _ = run("scan", f"https://{ADDRESS}:{target.port}", *options)

    assert (target.connections, target.requests, code) == (4, ["/robots.txt", "/", "/next"], 3)
    assert "\nWarning: probes halted: The certificate of the target has expired.\n" in stderr


# --- The other refusals that no retry would change ---------------------------------------------

NO_COMMON_VERSION = (
    "The target and Patchwork have no TLS version in common: TLS 1.2 or later is needed."
)
NOT_TLS = (
    "The target did not answer with valid TLS on this port: its address may start with http://."
)
SERVER_HELLO = b"\x03\x01" + bytes(33) + b"\0\x2f\0"  # TLS 1.0, a cipher suite, no compression
OLD_SERVER = b"\x16\x03\x01\0\x2a\x02\0\0\x26" + SERVER_HELLO


def wants_a_certificate(version: ssl.TLSVersion, connection: Connection) -> None:
    """Refuses a client without a certificate, then waits until the client has read the refusal."""
    context = with_settings(
        certificate(TRUSTED),
        verify_mode=ssl.CERT_REQUIRED,
        minimum_version=version,
        maximum_version=version,
    )
    stream = context.wrap_socket(
        connection.request, server_side=True, do_handshake_on_connect=False
    )
    with contextlib.suppress(ssl.SSLError):
        stream.do_handshake()
    with socket.socket(fileno=stream.detach()) as connected:
        connected.settimeout(5)
        while connected.recv(4096):
            pass


OTHER_REFUSALS = {
    "no common version": (
        with_settings(certificate(TRUSTED), minimum_version=ssl.TLSVersion.TLSv1_3),
        NO_COMMON_VERSION,
    ),
    "TLS 1.0 only": (answers(OLD_SERVER), NO_COMMON_VERSION),
    "no common cipher suite, or a client certificate": (
        functools.partial(wants_a_certificate, ssl.TLSVersion.TLSv1_2),
        "The target refused the TLS connection: no common cipher suite, or a client certificate is "
        "required.",
    ),
    "HTTP without TLS": (answers(b"HTTP/1.1 400 zq7Marker\r\n\r\n"), NOT_TLS),
    "another protocol": (answers(b"SSH-2.0-zq7Marker\r\n"), NOT_TLS),
}


@pytest.mark.parametrize(("behaviour", "sentence"), OTHER_REFUSALS.values(), ids=OTHER_REFUSALS)
def test_the_scan_names_the_other_refusals(
    monkeypatch, trust: ssl.SSLContext, behaviour, sentence: str
) -> None:
    monkeypatch.setattr(trust, "maximum_version", ssl.TLSVersion.TLSv1_2)
    with serve(behaviour) as target:
        code, stderr, output = run("scan", f"https://{NAME}:{target.port}")

    assert (target.connections, target.requests, code) == (1, [], 3)
    assert stderr.endswith(f"\nReconnaissance failed: {sentence}\n")
    assert MARKER not in output


# --- What can change keeps its three attempts --------------------------------------------------


@pytest.mark.parametrize("behaviour", [cuts, stays_silent, answers(b"\x15\x03\x03\0\2\2\x50")])
@pytest.mark.asyncio
async def test_a_failure_that_can_change_is_tried_three_times(behaviour: Behaviour) -> None:
    sleeper = RecordingSleeper()
    limits = ScanLimits(requests_per_second=10, request_timeout_seconds=0.5)
    with serve(behaviour) as target:
        async with TargetClient(
            limits=limits, allow_private=True, resolver=FakeResolver((ADDRESS,)), sleeper=sleeper
        ) as client:
            with pytest.raises(RepeatedConnectionError, match="after three attempts"):
                await client.get(f"https://{NAME}:{target.port}/")

    assert target.connections == 3 and sleeper.delays == [1.0, 2.0]


@pytest.mark.asyncio
async def test_a_refusal_is_not_followed_by_a_delay() -> None:
    sleeper = RecordingSleeper()
    with serve(CERTIFICATES["expired"][1]) as target:
        async with TargetClient(
            allow_private=True, resolver=FakeResolver((ADDRESS,)), sleeper=sleeper
        ) as client:
            with pytest.raises(TLSRefusedError):
                await client.get(f"https://{NAME}:{target.port}/")

    assert target.connections == 1 and sleeper.delays == []


def test_a_client_certificate_that_is_required_after_the_handshake_is_named() -> None:
    """In TLS 1.3 the refusal comes with the first answer: httpx does not translate this error."""
    with serve(functools.partial(wants_a_certificate, ssl.TLSVersion.TLSv1_3)) as target:
        code, stderr, _ = run("scan", f"https://{NAME}:{target.port}")

    assert (target.connections, code) == (1, 3)
    assert stderr.endswith("failed: The target requires a client certificate.\n")


# --- A redirect to another origin --------------------------------------------------------------

AUTHORIZATION = " You need an authorization for this host."
INVALID = "The redirect contains an invalid URL."


def advice(origin: str, reminder: str = "") -> str:
    return (
        "The target redirects to another origin, which Patchwork does not follow. "
        f"To read this page, scan {origin} instead.{reminder}"
    )


REDIRECTS = {
    "HTTPS on the same host": (
        "https://lab.test/zq7Marker?token=zq7Marker#zq7Marker",
        advice("https://lab.test"),
    ),
    "HTTPS with its usual port": ("https://LAB.test:443/zq7Marker", advice("https://lab.test")),
    "another port": ("http://lab.test:8443/?zq7Marker", advice("http://lab.test:8443")),
    "another host": (
        "https://www.lab.test/zq7Marker?token=zq7Marker#zq7Marker",
        advice("https://www.lab.test", AUTHORIZATION),
    ),
    "another host, without a scheme": (
        "//www.lab.test/zq7Marker",
        advice("http://www.lab.test", AUTHORIZATION),
    ),
    "an address": ("http://[::1]:8080/zq7Marker", advice("http://[::1]:8080", AUTHORIZATION)),
    "an international name": (
        "https://xn--fa-hia.test/zq7Marker",
        advice("https://xn--fa-hia.test", AUTHORIZATION),
    ),
    "a name with a final dot": ("https://lab.test./", advice("https://lab.test.", AUTHORIZATION)),
    "a name that a shell would run": ("https://lab.test$(zq7Marker)/", INVALID),
    "a name with a space": ("https://zq7Marker lab.test/", INVALID),
    "an invalid address": ("http://[zq7Marker]/", INVALID),
    "an address without its end": ("http://[zq7Marker/", INVALID),
    "an invalid port": ("http://lab.test:zq7Marker/", INVALID),
    "a port that is too large": ("http://lab.test:99999/zq7Marker", INVALID),
    "credentials": ("https://zq7Marker:zq7Marker@lab.test/", INVALID),
    "another scheme": ("javascript:zq7Marker", INVALID),
}


@pytest.mark.parametrize("whole_site", [True, False], ids=["whole site", "root page"])
@pytest.mark.parametrize(("location", "sentence"), REDIRECTS.values(), ids=REDIRECTS)
def test_the_message_gives_the_origin_to_scan(
    location: str, sentence: str, whole_site: bool
) -> None:
    answer = redirect(location)
    with serve(site({}, default=answer) if whole_site else site({"/": answer})) as target:
        origin = f"http://{NAME}:{target.port}"
        code, stderr, output = run("scan", origin)

    robots = "crawling forbidden: robots.txt is unreachable or inaccessible: "
    assert target.requests == ["/robots.txt", "/"][: 1 if whole_site else 2]
    assert stderr == (
        f"Authorization confirmed for {origin}.\n"
        f"Warning: page not explored {origin}/: {robots if whole_site else ''}{sentence}\n"
    )
    assert code == 3 and MARKER not in output


def test_the_other_origin_is_never_contacted() -> None:
    with serve(site({"/": OK})) as other:
        everywhere = redirect(f"http://{NAME}:{other.port}/{MARKER}")
        with serve(site({}, default=everywhere)) as target:
            code, stderr, _ = run("scan", f"http://{NAME}:{target.port}")

    assert (target.connections, other.connections, code) == (1, 0, 3)
    assert f"scan http://{NAME}:{other.port} instead." in stderr


NOT_FOLLOWED = "The page redirects to another origin, which Patchwork does not follow."
ELSEWHERE = {
    "a service of somebody else": ("https://sso.test/zq7Marker?token=zq7Marker", "sso.test"),
    "HTTPS on the same host": ("https://lab.test/login?token=zq7Marker", "https://lab.test"),
    "another port": ("http://lab.test:8443/login?token=zq7Marker", "lab.test:8443"),
}


@pytest.mark.parametrize(("location", "hidden"), ELSEWHERE.values(), ids=ELSEWHERE)
def test_a_linked_page_that_redirects_elsewhere_has_a_fixed_sentence(
    tmp_path: Path, location: str, hidden: str
) -> None:
    """The destination is often the service of somebody else: no advice to scan it."""
    pages = {
        "/": http("200 OK", '<a href="/login?token=zq7Marker">login</a>'),
        "/login?token=zq7Marker": redirect(location),
    }
    with serve(site(pages)) as target:
        origin = f"http://{NAME}:{target.port}"
        code, stderr, output = run("scan", origin, *FORMATS, "--output", str(tmp_path / "out"))
    report, markdown, page = written_in(tmp_path / "out")

    assert code == 0 and "1 page(s) explored.\n" in output
    assert f"\nWarning: page not explored {origin}/login: {NOT_FOLLOWED}\n" in stderr
    refused = Report.model_validate_json(report).scan.pages_not_explored
    assert [(item.url, item.message) for item in refused] == [(f"{origin}/login", NOT_FOLLOWED)]
    for text in (output, report, markdown, page):
        assert NOT_FOLLOWED in text and hidden not in text and MARKER not in text


# --- No page was explored ----------------------------------------------------------------------

NOTHING_READ = "No page was explored: the technologies of the target were not analyzed."
TO_HTTPS = redirect(f"https://{ADDRESS}/zq7Marker?token=zq7Marker")
TRY_HTTPS = f"scan https://{ADDRESS} instead."
NO_PAGE = {
    "robots.txt forbids the root page": (
        {"/robots.txt": http("200 OK", "User-agent: *\nDisallow: /")},
        "the root page is refused by the robots.txt rules",
    ),
    "robots.txt asks for a password": (
        {"/robots.txt": http("401 Unauthorized")},
        "robots.txt is unreachable or inaccessible: the site asks for a password (HTTP 401)",
    ),
    "robots.txt is refused": (
        {"/robots.txt": http("403 Forbidden")},
        "robots.txt is unreachable or inaccessible: the site refuses access (HTTP 403)",
    ),
    "robots.txt fails": ({"/robots.txt": http("500 Error")}, "HTTP 500"),
    "robots.txt is limited": (
        {"/robots.txt": http("503 Later")},
        "the target is rate limiting (429/503)",
    ),
    "robots.txt is cut": ({"/robots.txt": b""}, "(RemoteProtocolError)."),
    "robots.txt is too large": (
        {"/robots.txt": b"HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\n\r\n"},
        "The response exceeds the maximum allowed size.",
    ),
    "robots.txt goes to HTTPS": ({"/robots.txt": TO_HTTPS}, TRY_HTTPS),
    "the root page goes to HTTPS": ({"/": TO_HTTPS}, TRY_HTTPS),
    "the root page has an invalid redirect": ({"/": redirect("http://[zq7Marker]/")}, INVALID),
    "the root page redirects to itself": (
        {"/": redirect("/")},
        "The maximum number of redirects is exceeded.",
    ),
}
ACTIVE = ["--mode", "active-safe", "--fail-on-exposure"]
OPTIONS = {
    "alone": [],
    "CVE": ["--check-cve"],
    "threshold": ["--check-cve", "--fail-on", "low"],
    "active-safe": ACTIVE,
    "active-safe and threshold": [*ACTIVE, "--check-cve", "--fail-on", "low"],
}
FORMATS = ["--format", "json", "--format", "markdown", "--format", "html"]


def written_in(folder: Path) -> list[str]:
    names = (f"patchwork-report.{suffix}" for suffix in ("json", "md", "html"))
    return [(folder / name).read_text(encoding="utf-8") for name in names]


@pytest.fixture(scope="module")
def knowledge() -> RemediationEngine:
    return RemediationEngine.from_knowledge_base()


@pytest.mark.parametrize("options", OPTIONS.values(), ids=OPTIONS)
@pytest.mark.parametrize(("pages", "reason"), NO_PAGE.values(), ids=NO_PAGE)
def test_a_scan_that_reads_no_page_exits_with_code_3(
    monkeypatch,
    tmp_path: Path,
    knowledge: RemediationEngine,
    pages: dict[str, bytes],
    reason: str,
    options: list[str],
) -> None:
    monkeypatch.setattr("patchwork.safety.client._backoff_delay", lambda *_: 0.0)
    monkeypatch.setattr(RemediationEngine, "from_knowledge_base", lambda: knowledge)
    with serve(site(pages)) as target:
        origin = f"http://{ADDRESS}:{target.port}"
        alone = run("scan", origin, *options)
        with_reports = run("scan", origin, *options, *FORMATS, "--output", str(tmp_path / "out"))
    report, markdown, page = written_in(tmp_path / "out")

    for code, stderr, output in (alone, with_reports):
        assert code == 3
        assert f"Warning: page not explored {origin}/: " in stderr and f"{reason}\n" in stderr
        assert "0 page(s) explored.\n" in output and f"{NOTHING_READ}\n" in output
        assert "No technology detected" not in output
        assert ("exposure(s) confirmed" in stderr) == ("active-safe" in options)
    scan = Report.model_validate_json(report).scan
    assert (scan.pages_explored, [item.url for item in scan.pages_not_explored]) == (
        0,
        [f"{origin}/"],
    )
    assert scan.pages_not_explored[0].message.endswith(reason)
    for text in (markdown, page):
        assert "No page was explored: the technologies of the target and their CVEs" in text
        assert text.count("Not analyzed: no page was explored.") == 1 + ("--check-cve" in options)
        assert "No component detected" not in text and "No applicable CVE" not in text
    assert MARKER not in "".join([with_reports[2], report, markdown, page])


@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ([], 0),
        (["--check-cve", "--fail-on", "low"], 0),
        (["--mode", "active-safe"], 0),
        (ACTIVE, 1),
        (["--fail-on", "low"], 2),
    ],
)
def test_a_scan_that_reads_a_page_keeps_its_code(options: list[str], expected: int) -> None:
    """The same site, with a page: the exposure that gives code 1 here gives code 3 above."""
    with serve(site({"/": OK})) as target:
        code, _, output = run("scan", f"http://{ADDRESS}:{target.port}", *options)

    assert code == expected and (target.connections == 0) == (expected == 2)
    assert "No page was explored" not in output
    assert ("1 page(s) explored." in output) == (expected != 2)


def test_the_reports_of_a_page_without_technology_say_that_nothing_was_compared(
    tmp_path: Path,
) -> None:
    with serve(site({"/": OK})) as target:
        options = ["--check-cve", *FORMATS, "--output", str(tmp_path / "out")]
        code, _, _ = run("scan", f"http://{ADDRESS}:{target.port}", *options)

    assert code == 0
    for text in written_in(tmp_path / "out")[1:]:
        assert "No component detected." in text and "No applicable CVE was found" not in text
        assert "Nothing was compared with the CVEs: no component was detected." in text
        assert "no page was explored" not in text.lower()
