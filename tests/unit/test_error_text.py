"""An error message is written by Patchwork: it never quotes a response.

httpx and h11 repeat the line that they refuse, so the value of a cookie, in the text of their
errors. ``describe_error`` replaces this text, and the tests below read the source code to find any
other place that would show it.
"""

import ast
import asyncio
import builtins
import importlib
import ssl
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import httpx
import pytest
from typer.testing import CliRunner

import patchwork
import patchwork.cli as cli
from patchwork.active import _problem
from patchwork.config import ScanLimits
from patchwork.recon.crawler import BoundedCrawler
from patchwork.safety.client import TargetClient
from patchwork.safety.errors import (
    RedirectPolicyError,
    RepeatedConnectionError,
    TargetSafetyError,
    TLSRefusedError,
    describe_error,
    tls_refusal,
)
from tests.fakes import FakeResolver, RecordingTransport, no_sleep

runner = CliRunner()
PUBLIC = FakeResolver(("93.184.216.34",))
PACKAGE = Path(patchwork.__file__).parent
MARKER = "zq7Marker"
TIMEOUT = "No answer in time"
NETWORK = "The connection failed or was lost"
SENTENCES = {
    "TimeoutException": TIMEOUT,
    "ConnectTimeout": TIMEOUT,
    "ReadTimeout": TIMEOUT,
    "WriteTimeout": TIMEOUT,
    "PoolTimeout": TIMEOUT,
    "NetworkError": NETWORK,
    "ConnectError": NETWORK,
    "ReadError": NETWORK,
    "WriteError": NETWORK,
    "CloseError": NETWORK,
    "RemoteProtocolError": "The HTTP response is invalid or incomplete",
    "DecodingError": "The body of the response cannot be decompressed",
}


def family(kind: type) -> set[type]:
    return {kind}.union(*(family(item) for item in kind.__subclasses__()))


HTTPX_ERRORS = sorted(
    (item for item in family(httpx.HTTPError) if item.__module__ == "httpx"),
    key=lambda item: item.__name__,
)


@pytest.mark.parametrize("kind", [*HTTPX_ERRORS, Exception], ids=lambda kind: kind.__name__)
def test_the_sentence_depends_on_the_type_only(kind: type[Exception]) -> None:
    error = kind.__new__(kind, f"illegal header line: {MARKER}")
    assert MARKER in str(error)

    sentence = SENTENCES.get(kind.__name__, "Unexpected error")
    assert describe_error(error) == f"{sentence} ({kind.__name__})."
    assert _problem(error) == "network error"  # the probes only give a code


def test_a_message_of_the_safety_rules_is_kept() -> None:
    text = "The redirect contains an invalid URL."

    assert describe_error(RedirectPolicyError(text)) == text


# --- A refused TLS connection: the sentence is fixed, and no text of the error is shown ----------


def certificate_error(number: int) -> ssl.SSLCertVerificationError:
    error = ssl.SSLCertVerificationError(1, MARKER)
    error.reason, error.verify_code, error.verify_message = MARKER, number, MARKER
    return error


def tls_error(name: str | None, text: str = MARKER) -> ssl.SSLError:
    error = ssl.SSLError(1, text)
    error.reason = name
    return error


UNKNOWN_AUTHORITY = "comes from an unknown authority, or its chain is incomplete."
OPENSSL_NUMBERS = {
    2: UNKNOWN_AUTHORITY,
    9: "is not valid yet.",
    10: "has expired.",
    18: "is self-signed.",
    19: UNKNOWN_AUTHORITY,
    20: UNKNOWN_AUTHORITY,
    21: UNKNOWN_AUTHORITY,
    62: "does not cover this host name.",
    64: "does not cover this IP address.",
    **dict.fromkeys((0, 1, 23, 26, 63, 66, 9999, -1), "was refused."),
}


@pytest.mark.parametrize("link", ["__cause__", "__context__"])
@pytest.mark.parametrize(("number", "end"), OPENSSL_NUMBERS.items())
def test_a_refused_certificate_has_a_fixed_sentence(number: int, end: str, link: str) -> None:
    error = httpx.ConnectError(MARKER)
    setattr(error, link, certificate_error(number))

    refusal = tls_refusal(error)

    assert type(refusal) is TLSRefusedError
    assert str(refusal) == f"The certificate of the target {end}"


NOT_TLS = (
    "The target did not answer with valid TLS on this port: its address may start with http://."
)
REFUSED = (
    "The target refused the TLS connection: no common cipher suite, or a client certificate is "
    "required."
)
UNNAMED_RECORD_FAILURE = "[SSL] record layer failure (_ssl.c:1010)"  # of Python 3.12


@pytest.mark.parametrize(
    ("name", "text", "sentence"),
    [
        ("WRONG_VERSION_NUMBER", MARKER, NOT_TLS),
        ("RECORD_LAYER_FAILURE", MARKER, NOT_TLS),
        (None, UNNAMED_RECORD_FAILURE, NOT_TLS),
        ("SSLV3_ALERT_HANDSHAKE_FAILURE", MARKER, REFUSED),
        ("TLS_ALERT_HANDSHAKE_FAILURE", MARKER, REFUSED),
    ],
    ids=["not TLS", "not TLS, other name", "not TLS, no name", "refusal", "refusal, OpenSSL 4"],
)
def test_a_failure_has_the_same_sentence_whatever_its_name(
    name: str | None, text: str, sentence: str
) -> None:
    """The name depends on the versions of Python and OpenSSL, and a computer has one of each."""
    error = httpx.ConnectError(MARKER)
    error.__context__ = tls_error(name, text)

    refusal = tls_refusal(error)

    assert type(refusal) is TLSRefusedError
    assert str(refusal) == sentence


@pytest.mark.parametrize(
    ("text", "attempts", "kind"),
    [
        (UNNAMED_RECORD_FAILURE, 1, TLSRefusedError),
        ("[SSL] unexpected eof while reading (_ssl.c:1010)", 3, RepeatedConnectionError),
        (MARKER, 3, RepeatedConnectionError),
    ],
    ids=["not TLS", "cut", "another text"],
)
@pytest.mark.asyncio
async def test_a_failure_without_a_name_keeps_its_three_attempts_unless_it_is_not_tls(
    text: str, attempts: int, kind: type[Exception]
) -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(MARKER) from tls_error(None, text)

    transport = RecordingTransport(fail)
    limits = ScanLimits(requests_per_second=10)

    async with TargetClient(
        limits=limits, resolver=PUBLIC, transport=transport, sleeper=no_sleep
    ) as client:
        with pytest.raises(kind):
            await client.get("https://example.com")

    assert len(transport.requests) == attempts


@pytest.mark.parametrize(
    "error",
    [
        None,
        OSError(MARKER),
        tls_error("UNEXPECTED_EOF_WHILE_READING"),
        tls_error("TLSV1_ALERT_INTERNAL_ERROR"),
        tls_error(None),
    ],
    ids=str,
)
def test_an_error_that_another_attempt_could_avoid_is_not_a_refusal(
    error: Exception | None,
) -> None:
    failed = httpx.ConnectError(MARKER)
    failed.__context__ = error

    assert tls_refusal(failed) is None


@pytest.mark.asyncio
async def test_a_refusal_does_not_try_the_other_address_of_the_host() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(MARKER) from certificate_error(10)

    transport = RecordingTransport(refuse)
    resolver = FakeResolver(("2606:4700:4700::1111", "1.1.1.1"))

    async with TargetClient(resolver=resolver, transport=transport) as client:
        with pytest.raises(TLSRefusedError, match="has expired"):
            await client.get("https://example.com")

    assert [request.url.host for request in transport.requests] == ["2606:4700:4700::1111"]


# --- The end of the scan duration: asyncio raises an error without a text ---------------------


class SilentPage(httpx.AsyncBaseTransport):
    """Answers at once, except for one path that never answers."""

    def __init__(self, path: str) -> None:
        self.path = path

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == self.path:
            await asyncio.sleep(30)
        return httpx.Response(200, content=b'<a href="/late">late</a>')


def expiring_client(path: str) -> TargetClient:
    """A client whose scan always ends 0.4 second after the start of a request."""
    times = iter([0.0])
    return TargetClient(
        limits=ScanLimits(scan_duration_seconds=1, requests_per_second=10),
        resolver=PUBLIC,
        transport=SilentPage(path),
        clock=lambda: next(times, 0.6),
    )


@pytest.mark.asyncio
async def test_a_page_cut_by_the_end_of_the_scan_has_a_message() -> None:
    async with expiring_client("/late") as client:
        result = await BoundedCrawler(client).crawl("https://example.com/")

    assert [(item.url, item.message, item.fatal) for item in result.errors] == [
        ("https://example.com/late", "The maximum scan duration is exceeded.", True)
    ]


def test_a_first_page_cut_by_the_end_of_the_scan_has_a_message(monkeypatch) -> None:
    monkeypatch.setattr(cli, "TargetClient", lambda **options: expiring_client("/"))

    result = runner.invoke(cli.app, ["scan", "https://example.com/", "--i-am-authorized"])

    assert result.exit_code == 3
    assert "Reconnaissance failed: The maximum scan duration is exceeded.\n" in result.stderr


# --- The two other messages of the command line that name such an error -----------------------


def test_the_verification_never_quotes_a_response(monkeypatch) -> None:
    async def broken(*args: object, **options: object) -> None:
        raise httpx.RemoteProtocolError(MARKER)

    monkeypatch.setattr(cli, "verify_ownership", broken)

    result = runner.invoke(
        cli.app, ["verify", "https://example.com", "--check", "--i-am-authorized"]
    )

    assert result.exit_code == 3 and MARKER not in result.output
    assert f"Could not verify: {SENTENCES['RemoteProtocolError']}" in result.stderr


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (httpx.RemoteProtocolError(MARKER), SENTENCES["RemoteProtocolError"]),
        (ValueError(MARKER), "Unexpected error (ValueError)."),
        (
            PermissionError(13, "Permission denied", "cache"),
            "Permission denied (cache).",
        ),
    ],
    ids=["httpx", "invalid value", "local folder"],
)
def test_the_search_for_cves_never_quotes_a_response(monkeypatch, error, message) -> None:
    async def broken(*args: object, **options: object) -> None:
        raise error

    def client(**options: object) -> TargetClient:
        nginx = httpx.Response(200, headers={"Server": "nginx/1.18.0"})
        return TargetClient(resolver=PUBLIC, transport=RecordingTransport(lambda request: nginx))

    monkeypatch.setattr(cli, "TargetClient", client)
    monkeypatch.setattr(cli, "_assess", broken)

    result = runner.invoke(
        cli.app, ["scan", "https://example.com/", "--i-am-authorized", "--check-cve"]
    )

    assert result.exit_code == 3 and MARKER not in result.output
    assert f"CVE correlation failed: {message}" in result.stderr


# --- No other place shows the text of such an error --------------------------------------------

# The entry point hides this text itself, unless PATCHWORK_DEBUG=1: see test_entry_point.py.
MODULES = sorted(path for path in PACKAGE.rglob("*.py") if path.name != "__main__.py")
SAFE_CALLS = {
    "describe_error",
    "tls_refusal",
    "_invalid_location",
    "_problem",
    "isinstance",
    "type",
}


def caught(node: ast.expr, module: ModuleType) -> tuple[type[BaseException], ...]:
    """The types named by an ``except`` clause: ``Name``, ``module.Name`` or a tuple of them."""
    if isinstance(node, ast.Tuple):
        return tuple(kind for item in node.elts for kind in caught(item, module))
    if isinstance(node, ast.Attribute):
        found = getattr(getattr(module, ast.unparse(node.value)), node.attr)
    else:
        name = ast.unparse(node)
        found = getattr(module, name, None) or getattr(builtins, name)
    return found if isinstance(found, tuple) else (found,)


def may_quote_a_response(kind: type[BaseException]) -> bool:
    """An error of httpx, or a type that includes one, such as ``Exception``."""
    if kind.__module__.startswith("patchwork."):
        return False  # its text is written by Patchwork
    return any(issubclass(item, kind) for item in (*HTTPX_ERRORS, httpx.InvalidURL))


def is_safe(node: ast.Name, parent: ast.AST) -> bool:
    if isinstance(parent, ast.Raise):
        return True  # raised again, or kept as the cause: nothing is shown here
    return (
        isinstance(parent, ast.Call)
        and node in parent.args
        and ast.unparse(parent.func) in SAFE_CALLS
    )


def raw_texts(source: str, module: ModuleType) -> Iterator[int]:
    """The lines that use an error of httpx other than through ``describe_error``."""
    for handler in ast.walk(ast.parse(source)):
        if not isinstance(handler, ast.ExceptHandler) or handler.name is None:
            continue
        assert handler.type is not None
        if not any(may_quote_a_response(kind) for kind in caught(handler.type, module)):
            continue
        for parent in ast.walk(handler):
            for node in ast.iter_child_nodes(parent):
                if isinstance(node, ast.Name) and node.id == handler.name:
                    if not is_safe(node, parent):
                        yield node.lineno


def module_of(path: Path) -> ModuleType:
    parts = ("patchwork", *path.relative_to(PACKAGE).with_suffix("").parts)
    return importlib.import_module(".".join(part for part in parts if part != "__init__"))


@pytest.mark.parametrize("path", MODULES, ids=lambda path: path.relative_to(PACKAGE).as_posix())
def test_no_module_shows_the_text_of_an_httpx_error(path: Path) -> None:
    source = path.read_text(encoding="utf-8")

    assert list(raw_texts(source, module_of(path))) == []


@pytest.mark.parametrize(
    "use",
    [
        "show(str(error))",
        "show(repr(error))",
        "show(error)",
        "show(f'{error}')",
        "show('%s' % error)",
        "show('{}'.format(error))",
        "show(error.args[0])",
        "raise ValueError(error)",
        "raise ValueError(str(error)) from None",
        "kept = error",
        "show(describe_error(str(error)))",
    ],
)
@pytest.mark.parametrize("kind", ["httpx.HTTPError", "(ValueError, httpx.ReadError)", "Exception"])
def test_the_search_finds_each_way_to_show_it(kind: str, use: str) -> None:
    source = f"try:\n    pass\nexcept {kind} as error:\n    {use}\n"

    assert list(raw_texts(source, cli)) == [4]


@pytest.mark.parametrize(
    ("kind", "use"),
    [
        ("httpx.HTTPError", "show(describe_error(error))"),
        ("httpx.HTTPError", "show(type(error).__name__)"),
        ("httpx.HTTPError", "raise ValueError('fixed') from error"),
        ("OSError", "show(error)"),
        ("TargetSafetyError", "show(error)"),
    ],
)
def test_the_search_accepts_a_text_written_by_patchwork(kind: str, use: str) -> None:
    source = f"try:\n    pass\nexcept {kind} as error:\n    {use}\n"

    assert list(raw_texts(source, cli)) == []


def test_a_message_of_the_safety_rules_never_quotes_a_response() -> None:
    """``host`` is the host of the target: another origin is refused before it is resolved.

    ``address`` and ``blocked`` come from the DNS answer. ``destination`` is the exception: it is
    the origin of a refused redirect, whose host has passed the rules of a host name.
    ``compression`` is one of the names that Patchwork knows. The others only choose a sentence.
    """
    names: set[str] = set()
    for path in sorted((PACKAGE / "safety").glob("*.py")):
        module = module_of(path)
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call):
                kind = getattr(module, ast.unparse(node.func), None)
                if isinstance(kind, type) and issubclass(kind, TargetSafetyError):
                    for argument in node.args:
                        found = (item for item in ast.walk(argument) if isinstance(item, ast.Name))
                        names.update(item.id for item in found)

    from_the_target = {"host", "address", "blocked", "destination"}
    fixed = {"max_attempts", "MAX_ATTEMPTS", "sentence", "reminder", "compression"}
    assert names == from_the_target | fixed
