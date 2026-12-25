"""The expressions applied to free text: the time follows its length, and each one gives the same
result as its simplest form.
"""

import random
import re
import time
from collections.abc import Callable

import pytest

from patchwork.ai import redact, validate
from patchwork.ai.redact import MASK
from patchwork.fingerprint import engine, extended
from patchwork.report import markdown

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
SIMPLE_JQUERY = re.compile(
    r"(?:^|/)jquery(?:[-\.]([0-9]+(?:\.[0-9]+){0,3}))?(?:\.min)?\.js(?:[?#].*)?$", re.IGNORECASE
)
SIMPLE_ODOO = re.compile(r"/web/static/src/[^\s\"']*odoo", re.IGNORECASE)
ODOO = dict(extended._COMPILED_ASSETS)["odoo"]

PIECES = [
    "a", "b", "com", "org", "1", "22", "-", ".", "..", "_", "+", "@", ":", "=", "://", "/", " ",
    "\t", ",", ";", "&", '"', "'", "<", ">", "?", "#", "é", "ſ", "\u212a", "ı", "A", "Z", "www.",
    "http", "https://", "ftp://", "token", "Secret", "password", "api_key", "session", "auth",
    "foo.com", "a@b.c", "/jquery.js", "/jquery-3.7.1.min.js", "jquery.js", "/web/static/src/",
    "odoo", "%", "(", "`", "*",
]  # fmt: skip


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


def version(match: re.Match[str] | None) -> object:
    return match and (match.group(1),)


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
    "jquery": (
        lambda text: version(SIMPLE_JQUERY.search(text)),
        lambda text: version(engine._JQUERY_SOURCE.search(text)),
    ),
    "odoo": (
        lambda text: SIMPLE_ODOO.search(text) is None,
        lambda text: ODOO.search(text) is None,
    ),
}


@pytest.mark.parametrize(("simple", "used"), SAME.values(), ids=SAME)
def test_the_result_is_the_one_of_the_simplest_form(simple, used) -> None:
    generator = random.Random(20261225)
    for _ in range(4000):
        pieces = generator.sample(PIECES, generator.randint(2, 7))
        text = "".join(generator.choices(pieces, k=generator.randint(1, 14)))
        assert used(text) == simple(text), text


REPEATED = ["a", "a-", "a.", "a+", "a@", "-", "token", "token-", "eyJaaaaa-", "www", "1", "é-"]
EXPRESSIONS: dict[str, Callable[[str], object]] = {
    "whole masking": redact.redact,
    "words of the AI": validate.technical_tokens,
    "Markdown": markdown.escape_inline,
}


@pytest.mark.parametrize("apply", EXPRESSIONS.values(), ids=EXPRESSIONS)
@pytest.mark.parametrize("piece", REPEATED)
@pytest.mark.parametrize("end", ["", "\n!"])
def test_a_long_text_takes_a_short_time(apply, piece: str, end: str) -> None:
    text = piece * (50_000 // len(piece)) + end

    began = time.perf_counter()
    apply(text)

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
