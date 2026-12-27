"""The expressions applied to free text: the time follows its length, and each one gives the same
result as its simplest form.
"""

import random
import re
import time
from collections.abc import Callable
from functools import partial

import pytest

from patchwork import distributions
from patchwork.ai import redact, validate
from patchwork.ai.redact import MASK
from patchwork.cve import correlate
from patchwork.exposure import interpret
from patchwork.fingerprint import engine, extended
from patchwork.fingerprint.common import WORDPRESS_JQUERY
from patchwork.models import HttpObservation, ReconObservation
from patchwork.recon.html_parser import ObservationHTMLParser
from patchwork.report import markdown, sanitize

SECRET_NAMES = (
    "token|secret|passw(?:or)?d|passwd|api[_-]?key|apikey|session|sessid|cookie|auth|credential|"
    "signature|bearer|jwt"
)
SIMPLE_REDACT_URL = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s\"'<>]+")
SIMPLE_PAIR = re.compile(
    rf"(?i)\b([a-z0-9_.-]*(?:{SECRET_NAMES})[a-z0-9_.-]*)\s*[=:]\s*[^\s,;&\"']+"
)
SIMPLE_URL = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://\S+|\bwww\.\S+", re.ASCII)
SIMPLE_DOMAIN = re.compile(r"(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b", re.ASCII)
SIMPLE_AUTOLINK = re.compile(r"(?i)(?:https?://|www\.)\S+|[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
THREE_NUMBERS = r"[0-9]+\.[0-9]+\.[0-9]+"
SIMPLE_JQUERY = re.compile(
    rf"(?:^|/)(?:(?:jquery[/@]({THREE_NUMBERS})/(?:dist/)?)?"
    r"jquery(?:[-\.]([0-9]+(?:\.[0-9]+){0,3}))?(?:\.slim)?(?:\.min)?\.js"
    rf"|jquery@(?:({THREE_NUMBERS})|[^/?#]*))(?:[?#].*)?$",
    re.IGNORECASE,
)
SIMPLE_WORDPRESS_JQUERY = re.compile(
    r"^[^?#]*/wp-includes/js/jquery/jquery(?:\.min)?\.js\?(?:[^#]*&)?"
    rf"(ver=({THREE_NUMBERS})(?:-wp)?)(?:[&#].*)?$",
    re.IGNORECASE,
)
SIMPLE_VERSION = r"([0-9]+(?:\.[0-9]+){0,3})(?![0-9]|\.[0-9])"
SIMPLE_RELEASE = rf"/{SIMPLE_VERSION}[^\s(),;]*(?:\s*\([^()]*\))*"
SIMPLE_HEADERS = {
    "nginx": rf"\bnginx(?:{SIMPLE_RELEASE}|(?![\w-]))",
    "apache": rf"\bApache(?:{SIMPLE_RELEASE}|(?![\w-])(?!\s+Tomcat\b))",
    "php": rf"\bPHP{SIMPLE_RELEASE}",
    "python": rf"\bC?Python{SIMPLE_RELEASE}",
    "tomcat": rf"(?<![\w.-])Tomcat(?:{SIMPLE_RELEASE}|(?![\w.-]))",
    "openssl": (
        r"(?<![\w.-])OpenSSL(?:/([0-9]+(?:\.[0-9]+){0,3}(?![0-9]|\.[0-9])"
        r"(?:[a-z]{1,2}(?![a-z0-9]))?)[^\s(),;]*(?:\s*\([^()]*\))*|(?![\w.-]))"
    ),
    "java": (
        r"(?<![\w.-])Java(?:/([0-9]+(?:\.[0-9]+){0,3}(?![0-9]|\.[0-9])"
        r"(?:_[0-9]+)?)[^\s(),;]*(?:\s*\([^()]*\))*|(?![\w.-]))"
    ),
}
HEADERS = {
    name: pattern
    for _, name, pattern in (
        *engine._HEADER_RULES,
        *((header, name, pattern) for name, header, pattern in extended._COMPILED_HEADERS),
    )
}
SIMPLE_GENERATOR = re.compile(rf"^Joomla!(?:\s+{SIMPLE_VERSION}|(?!\w))", re.IGNORECASE)
SIMPLE_ODOO = re.compile(r"/web/static/src/[^\s\"']*odoo", re.IGNORECASE)
ODOO = dict(extended._COMPILED_ASSETS)["odoo"]

PIECES = [
    "a", "b", "com", "org", "1", "22", "-", ".", "..", "_", "+", "@", ":", "=", "://", "/", " ",
    "\t", ",", ";", "&", '"', "'", "<", ">", "?", "#", "é", "ſ", "\u212a", "ı", "A", "Z", "www.",
    "http", "https://", "ftp://", "token", "Secret", "password", "api_key", "session", "auth",
    "foo.com", "a@b.c", "/jquery.js", "/jquery-3.7.1.min.js", "jquery.js", "/web/static/src/",
    "odoo", "%", "(", "`", "*",
]  # fmt: skip
NUMBER_PIECES = [
    "1",
    "22",
    "1.",
    ".3",
    "3.4.1",
    "1.12.4",
    "1.2.3.4",
    ".5",
    "-",
    ".",
    "a",
    "\t",
    " ",
]
HEADER_PIECES = [
    *NUMBER_PIECES, "/", ",", ";", "(", ")", "(Debian)", " (Win64)", "-3+deb10u3", "zh", "é",
    "nginx/", "Apache", "Apache/2.4.38", " Tomcat", "Tomcat/", "PHP/7.4.3", "C", "Python/",
    "OpenSSL/", "OpenSSL/1.1.1", "Java", "Java/1.8.0", "_",
]  # fmt: skip
ADDRESS_PIECES = [
    *NUMBER_PIECES, "/", "/jquery/", "/jquery@", "/jquery-", "/jquery", "jquery", "dist/", ".slim",
    ".min", ".js", "/jquery.js", "/jquery.min.js", "?", "#", "?v=1",
]  # fmt: skip
WORDPRESS_PIECES = [
    "/wp-includes/js/jquery/jquery.js?ver=", "/wp-includes/js/jquery/jquery.min.js?", "ver=",
    "&ver=", "?", "&", "#", "/", "a=1", "3.4.1", "1.12.4", "1.7", "2", "-wp", "-",
]  # fmt: skip
GENERATOR_PIECES = [*NUMBER_PIECES, "Joomla!", "Joomla! ", "Joomla! 4.4.2", "rc1", "é"]


def spans(pattern: re.Pattern[str], text: str) -> list[list[int]]:
    """What the expression finds. Two addresses that touch each other count as one."""
    found: list[list[int]] = []
    for match in pattern.finditer(text):
        if found and found[-1][1] == match.start():
            found[-1][1] = match.end()
        else:
            found.append([match.start(), match.end()])
    return found


def mask_simple_url(match: re.Match[str]) -> str:
    scheme, _, rest = match.group(0).partition("://")
    authority, slash, path = rest.partition("/")
    authority = re.split(r"[?#]", authority.rpartition("@")[2])[0]
    return f"{scheme}://{authority}{re.split(r'[?#]', slash + path)[0]}"


def hide(match: re.Match[str]) -> str:
    return f"{match.group(1)}={MASK}"


def groups(match: re.Match[str] | None) -> object:
    return match and match.groups()


def releases(pattern: re.Pattern[str], text: str) -> list[tuple[str, str]]:
    """Each proof that is found, with its version."""
    return [(match.group(0), match.group(1)) for match in pattern.finditer(text)]


SAME: dict[str, tuple[Callable[[str], object], Callable[[str], object]]] = {
    "address to mask": (
        lambda text: SIMPLE_REDACT_URL.sub(mask_simple_url, text),
        lambda text: redact._URL.sub(redact._mask_url, text),
    ),
    "secret pair": (
        lambda text: SIMPLE_PAIR.sub(hide, text),
        lambda text: redact._SENSITIVE_PAIR.sub(hide, text),
    ),
    "address of the AI": (SIMPLE_URL.findall, validate._URL.findall),
    "domain of the AI": (SIMPLE_DOMAIN.findall, validate._DOMAIN.findall),
    "address in Markdown": (
        lambda text: spans(SIMPLE_AUTOLINK, text),
        lambda text: spans(markdown._AUTOLINK, text),
    ),
    "odoo": (
        lambda text: SIMPLE_ODOO.search(text) is None,
        lambda text: ODOO.search(text) is None,
    ),
}


VERSIONS: dict[str, tuple[Callable[[str], object], Callable[[str], object], list[str]]] = {
    "jquery": (
        lambda text: groups(SIMPLE_JQUERY.search(text)),
        lambda text: groups(engine._JQUERY_SOURCE.search(text)),
        ADDRESS_PIECES,
    ),
    "jquery of WordPress": (
        lambda text: groups(SIMPLE_WORDPRESS_JQUERY.match(text)),
        lambda text: groups(WORDPRESS_JQUERY.match(text)),
        WORDPRESS_PIECES,
    ),
    "generator": (
        lambda text: groups(SIMPLE_GENERATOR.search(text)),
        lambda text: groups(dict(extended._COMPILED_GENERATORS)["joomla"].search(text)),
        GENERATOR_PIECES,
    ),
} | {
    f"header of {name}": (
        partial(releases, re.compile(simple, re.IGNORECASE)),
        partial(releases, HEADERS[name]),
        HEADER_PIECES,
    )
    for name, simple in SIMPLE_HEADERS.items()
}


@pytest.mark.parametrize(("simple", "used"), SAME.values(), ids=SAME)
def test_the_result_is_the_one_of_the_simplest_form(simple, used) -> None:
    generator = random.Random(20261225)
    for _ in range(4000):
        pieces = generator.sample(PIECES, generator.randint(2, 7))
        text = "".join(generator.choices(pieces, k=generator.randint(1, 14)))
        assert used(text) == simple(text), text


@pytest.mark.parametrize(("simple", "used", "pieces"), VERSIONS.values(), ids=VERSIONS)
def test_the_version_is_the_one_of_the_simplest_form(simple, used, pieces) -> None:
    generator = random.Random(20261227)
    found = set()
    for _ in range(12_000):
        text = "".join(generator.choices(pieces, k=generator.randint(1, 9)))
        expected = simple(text)
        assert used(text) == expected, text
        found.add(str(expected))
    assert len(found) > 10  # the random texts do contain what the expression looks for


REPEATED = [
    "a", "a-", "a.", "a+", "a@", "-", "token", "token-", "eyJaaaaa-", "www", "1", "é-", "://a",
    "%", "%aa",
]  # fmt: skip


def detect(text: str) -> object:
    """The text in each place where a version is read: headers, generator and address."""
    http = HttpObservation(
        "https://lab.test/", 200, (("server", text), ("x-powered-by", text)), b"", (), None
    )
    page = ObservationHTMLParser()
    page.generators, page.script_sources = [text], [text]
    return engine.FingerprintEngine().detect_page(ReconObservation(http, ()), page)


EXPRESSIONS: dict[str, Callable[[str], object]] = {
    "name of a system": partial(correlate._NOT_IN_A_NAME.sub, " "),
    "name of a distribution": lambda text: [
        expression.search(text) for _, expression in distributions._DISTRIBUTIONS
    ],
    "whole masking": redact.redact,
    "words of the AI": validate.technical_tokens,
    "Markdown": markdown.escape_inline,
    "unreadable address": lambda text: sanitize.sanitize_url(f"https://[{text}"),
    "text that is cut": lambda text: sanitize._CUT_HOST.sub("", f"https://{text}"),
    "address of a file": lambda text: interpret._decoded(text, "utf-8"),
}


@pytest.mark.parametrize("apply", EXPRESSIONS.values(), ids=EXPRESSIONS)
@pytest.mark.parametrize("piece", REPEATED)
@pytest.mark.parametrize("end", ["", "\n!"])
def test_a_long_text_takes_a_short_time(apply, piece: str, end: str) -> None:
    text = piece * (50_000 // len(piece)) + end

    began = time.perf_counter()
    apply(text)

    assert time.perf_counter() - began < 5  # a wide margin: well under one second is expected


@pytest.mark.parametrize("beginning", ["", "OpenSSL/1.1.1", "Java/1.8.0_", "Joomla! "])
@pytest.mark.parametrize(
    "piece",
    [
        "1", "1.", " ", "(", "()", " (a)", " (", "a", "-", "nginx/1", "Apache ", "PHP/1.1.1 (",
        "/jquery/1.1.1/", "/jquery@", "/jquery-1.1.1", "/wp-includes/js/jquery/jquery.js?",
        "/wp-includes/js/jquery/jquery.js?ver=1.1.1&", "&ver=1.1.1",
    ],
)  # fmt: skip
def test_the_versions_of_a_long_text_are_read_in_a_short_time(
    monkeypatch, beginning: str, piece: str
) -> None:
    # Without the limit of length of the addresses: the expressions must be fast by themselves.
    monkeypatch.setattr("patchwork.addresses.MAX_ADDRESS_LENGTH", 100_000)
    monkeypatch.setattr("patchwork.fingerprint.engine.MAX_ADDRESS_LENGTH", 100_000)
    text = beginning + piece * (50_000 // len(piece)) + "!"

    began = time.perf_counter()
    detect(text)

    assert time.perf_counter() - began < 5  # a wide margin: well under one second is expected


def test_many_beginnings_of_a_token_take_a_short_time() -> None:
    text = "eyJaaaaa-" * 40_000

    began = time.perf_counter()
    assert redact._JWT.search(text) is None

    assert time.perf_counter() - began < 5


@pytest.mark.parametrize(
    "sizes", [(20, 200, 43), (20, 4096, 43), (20, 5000, 43), (5000, 5000, 600)]
)
def test_a_long_token_is_masked_whatever_its_length(sizes) -> None:
    header, payload, signature = ("Ab1_" * (size // 4 + 1) for size in sizes)
    text = f"see eyJ{header}.eyJ{payload}.{signature} here"

    assert "Ab1_" not in redact.redact(text)
