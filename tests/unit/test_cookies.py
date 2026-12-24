"""A Set-Cookie header is read as RFC 6265 says, and the value of the cookie is never kept.

The expected results are written from sections 5.1.1 and 5.2 of the RFC, not from the code.
SameSite is not in the RFC: its rule comes from the draft of the next version (6265bis).
"""

import dataclasses
import logging
import random
import re
import time
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from patchwork.fingerprint.engine import FingerprintEngine
from patchwork.models import (
    Confidence,
    CookieObservation,
    HttpObservation,
    ReconObservation,
    UnreadableCookie,
    UnreadableReason,
)
from patchwork.recon.cookies import collect_cookies, read_cookie
from patchwork.safety.client import TargetResponse

URL = "https://lab.example/login"
NOW = datetime(2026, 12, 1, tzinfo=UTC)
PAST = "Thu, 01 Jan 1970 00:00:00 GMT"
FUTURE = "Thu, 24 Dec 2026 20:00:00 GMT"
MARKER = "zq7Marker"
NO_EQUAL_SIGN = "unreadable: reason=no_equal_sign"
EMPTY_NAME = "unreadable: reason=empty_name"

#: Headers that servers send, or that a reader can get wrong. What is absent is not listed.
HEADERS = {
    "sid=v; Path=/; Secure; HttpOnly; SameSite=Lax": (
        "sid: path=/, secure, http_only, same_site=lax"
    ),
    (
        "__cf_bm=v; path=/; expires=Thu, 24-Dec-26 20:00:00 GMT; domain=.example.com; HttpOnly; "
        "Secure; SameSite=None; Partitioned"
    ): "__cf_bm: domain=example.com, path=/, secure, http_only, same_site=none",
    "sid=v; Path=/; Priority=High; Secure; HttpOnly": "sid: path=/, secure, http_only",
    "sid=v; Secure; HttpOnly; Priority=High": "sid: secure, http_only",
    "sid=v; SameParty; Secure": "sid: secure",
    "sid=v; Foo=bar; Secure": "sid: secure",
    'prefs={"a":1,"b":2}; Path=/; Secure': "prefs: path=/, secure",
    "a[b]=v; Secure; HttpOnly": "a[b]: secure, http_only",
    "cart=hello world; Secure; HttpOnly": "cart: secure, http_only",
    "my cookie=v; Secure": "my cookie: secure",
    "x=1, 2; Secure": "x: secure",
    "ville=Épinal; Secure": "ville: secure",
    "clé=v; Secure": "clé: secure",
    "a/b=v; Secure": "a/b: secure",
    "user@site=v; Secure": "user@site: secure",
    "a,b=v; Secure": "a,b: secure",
    "version=2; Path=/; Secure": "version: path=/, secure",
    "path=home; Secure": "path: secure",
    "domain=x; Secure": "domain: secure",
    "$id=v; Secure": "$id: secure",
    "sid=v; Secure=true": "sid: secure",
    "sid=v; Secure=; HttpOnly=": "sid: secure, http_only",
    "sid=v; SameSite; Secure": "sid: secure",
    "sid=v; Path; Secure": "sid: secure",
    "sid=v; Expires=Thursday, 24-Dec-26 20:00:00 GMT; Secure": "sid: secure",
    "sid=v; Expires=Thu, 24 Dec 2026 20:00:00 UTC; Secure": "sid: secure",
    "sid=v; Expires=Thu, 24 Dec 2026 20:00:00 +0000; Secure": "sid: secure",
    "sid=v; Expires=Thu Dec 24 20:00:00 2026; Secure": "sid: secure",
    "sid=v; Expires=Thu, 4 Dec 2026 20:00:00 GMT; Secure": "sid: secure",
    "sid=v;; Secure; HttpOnly": "sid: secure, http_only",
    "sid=v; ; Secure; HttpOnly": "sid: secure, http_only",
    "sid=v; Secure;": "sid: secure",
    "sid=v;\tSecure;\tHttpOnly": "sid: secure, http_only",
    'sid="v"; Secure': "sid: secure",
    'sid="a;b"; Secure': "sid: secure",  # a quote protects nothing: the value is "a
    'sid="v; Secure': "sid: secure",
    "sid=; Secure": "sid: secure",
    "justvalue; Secure": NO_EQUAL_SIGN,
    "=v; Secure": EMPTY_NAME,
    "sid=a\x01b; Secure": "sid: secure",  # the draft refuses a control character, not the RFC
    "sid=a\x7fb; Secure": "sid: secure",
    "SID=v; SECURE; HTTPONLY; SAMESITE=STRICT": "SID: secure, http_only, same_site=strict",
    "sid=v; SameSite=Lax; SameSite=None": "sid: same_site=none",
    'sid=v; SameSite="Strict"; Secure': "sid: secure",
    "sid=v; SameSite=foo; Secure": "sid: secure",
    "sid=v; Domain=; Secure": "sid: secure",
    "a=1; Path=/, b=2; Path=/; Secure": "a: path=/, secure",  # one header is one cookie
    "sid=YWI=; Secure": "sid: secure",
    "a:b=v; Secure": "a:b: secure",
    "sid=v; Path=app; Secure": "sid: secure",
}

#: One rule of section 5.2 on each line.
RULES = {
    "": NO_EQUAL_SIGN,
    ";": NO_EQUAL_SIGN,
    "sid": NO_EQUAL_SIGN,
    "sid; Path=/": NO_EQUAL_SIGN,
    "; sid=v; Secure": NO_EQUAL_SIGN,  # only what precedes the first ";" can be a cookie
    "=": EMPTY_NAME,
    "==sid": EMPTY_NAME,
    " \t = v; Secure": EMPTY_NAME,
    " \t sid \t = v ;\t Secure \t;": "sid: secure",
    "sid=v;SECURE;httponly; PaTh = /a b ": "sid: path=/a b, secure, http_only",
    "sid=v=; Secure": "sid: secure",  # cut at the first "=" only
    "Secure=v": "Secure",
    "a=1; b=2; Secure": "a: secure",  # "b" is an unknown attribute, not a second cookie
    "sid=v; Secure=false; HttpOnly=0": "sid: secure, http_only",  # present, whatever their value
    "sid=v; Secure x; x Secure; Secure\x0b; \xa0Secure; =Secure": "sid",  # another name each time
    "sid=v; Path=/a; Path=/b": "sid: path=/b",  # the last one wins
    "sid=v; Path=/a; Path=b": "sid",  # the last one gives the default path
    "sid=v; Domain=a.example; Domain=B.example": "sid: domain=b.example",
    "sid=v; Domain=a.example; Domain=": "sid: domain=a.example",  # an empty one is ignored
    "sid=v; Domain=a.example; Domain=.": "sid",
    "sid=v; Domain=..a.example": "sid: domain=.a.example",  # only one dot is removed
    "sid=v; SameSite=Lax; SameSite=foo": "sid",
}

DELETED = {
    "Max-Age=0": True,
    "max-age = -1 ": True,
    "Max-Age=-0": True,
    "Max-Age=000": True,
    "Max-Age=-" + "9" * 5000: True,
    "Max-Age=" + "9" * 5000: False,
    "Max-Age=1": False,
    f"Expires={PAST}": True,
    f"Expires={FUTURE}": False,
    # Max-Age wins over Expires, in any order.
    f"Max-Age=0; Expires={FUTURE}": True,
    f"Expires={FUTURE}; Max-Age=0": True,
    f"Max-Age=60; Expires={PAST}": False,
    f"Expires={PAST}; Max-Age=60": False,
    # The last one of each kind wins.
    "Max-Age=60; Max-Age=0": True,
    "Max-Age=0; Max-Age=60": False,
    f"Expires={FUTURE}; Expires={PAST}": True,
    f"Expires={PAST}; Expires={FUTURE}": False,
    # One that is not valid is ignored: it deletes nothing, and it replaces nothing.
    "Max-Age": False,
    "Max-Age=": False,
    "Max-Age=-": False,
    "Max-Age=+0": False,
    "Max-Age=0.0": False,
    "Max-Age=0s": False,
    'Max-Age="0"': False,
    "Max-Age=\u0660": False,  # a zero, but not one of the ten ASCII digits
    "Expires": False,
    "Expires=0": False,
    "Expires=-1": False,
    "Max-Age=0; Max-Age=soon": True,
    f"Expires={PAST}; Max-Age=soon": True,
    f"Expires={PAST}; Expires=soon": True,
}

DATES = {
    "Thu, 24 Dec 2026 20:00:00 GMT": datetime(2026, 12, 24, 20, tzinfo=UTC),
    "Thu, 24-Dec-26 20:00:00 GMT": datetime(2026, 12, 24, 20, tzinfo=UTC),
    "Thursday, 24-Dec-26 20:00:00 GMT": datetime(2026, 12, 24, 20, tzinfo=UTC),
    "Thu Dec 24 20:00:00 2026": datetime(2026, 12, 24, 20, tzinfo=UTC),
    "Thu, 24 Dec 2026 20:00:00 UTC": datetime(2026, 12, 24, 20, tzinfo=UTC),
    "Thu, 24 Dec 2026 20:00:00 +0200": datetime(2026, 12, 24, 20, tzinfo=UTC),  # always in UTC
    "Mon, 4 Dec 2026 20:00:00 GMT": datetime(2026, 12, 4, 20, tzinfo=UTC),  # the day is not read
    "2026 DECEMBER 20:00:00 24": datetime(2026, 12, 24, 20, tzinfo=UTC),  # in any order
    "24th Dec 2026AD 1:2:3Z 7:8:9": datetime(2026, 12, 24, 1, 2, 3, tzinfo=UTC),
    "1 Jan 70 0:0:1": datetime(1970, 1, 1, 0, 0, 1, tzinfo=UTC),
    "31 Dec 99 23:59:59": datetime(1999, 12, 31, 23, 59, 59, tzinfo=UTC),
    "1 Jan 69 0:0:0": datetime(2069, 1, 1, tzinfo=UTC),
    "29 Feb 2028 0:0:0": datetime(2028, 2, 29, tzinfo=UTC),
    "1 Jan 1601 0:0:0": datetime(1601, 1, 1, tzinfo=UTC),
    "31 Dec 9999 23:59:58": datetime(9999, 12, 31, 23, 59, 58, tzinfo=UTC),
}
NOT_DATES = [
    "", "0", "soon", "24 Dec 2026", "24 Dec 20:00:00", "24 2026 20:00:00", "Dec 2026 20:00:00",
    "24 Dec 2026 20:00", "24 Dec 2026 24:00:00", "24 Dec 2026 20:60:00", "24 Dec 2026 20:00:60",
    "24 Dec 2026 020:00:00", "0 Dec 2026 20:00:00", "32 Dec 2026 20:00:00", "29 Feb 2027 20:00:00",
    "31 Dec 1600 20:00:00", "24 Dec 12026 20:00:00", "24 D\xe9c 2026 20:00:00",
    "\u0662\u0664 Dec 2026 20:00:00",
]  # fmt: skip


def describe(found: CookieObservation | UnreadableCookie) -> str:
    """Every field that was read, so that a field too many is seen too."""
    fields = dataclasses.asdict(found)
    assert fields.pop("source_url") == URL
    name = fields.pop("name", "unreadable")
    read = [
        key if value is True else f"{key}={value}"
        for key, value in fields.items()
        if value is not None and value is not False
    ]
    return ": ".join([name, ", ".join(read)]) if read else name


def is_deleted(attributes: str, now: datetime = NOW) -> bool:
    found = read_cookie(f"sid=v; {attributes}", URL, now)
    assert isinstance(found, CookieObservation)
    return found.deleted


@pytest.mark.parametrize(("header", "expected"), (HEADERS | RULES).items())
def test_a_header_is_read_as_the_rfc_says(header, expected) -> None:
    assert describe(read_cookie(header, URL, NOW)) == expected


@pytest.mark.parametrize(("header", "expected"), (HEADERS | RULES).items())
def test_the_value_changes_nothing_and_is_not_kept(header, expected, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    pair, end, attributes = header.partition(";")

    found = read_cookie(f"{pair}{MARKER}{end}{attributes}", URL, NOW)

    assert describe(found) == expected
    assert MARKER not in repr(found)
    assert caplog.text == ""


@pytest.mark.parametrize(("attributes", "expected"), DELETED.items())
def test_a_cookie_that_the_server_deletes_is_still_observed(attributes, expected) -> None:
    assert is_deleted(attributes) is expected


@pytest.mark.parametrize(("text", "date"), DATES.items())
def test_a_cookie_is_deleted_as_soon_as_its_date_is_in_the_past(text, date) -> None:
    assert not is_deleted(f"Expires={text}", date)
    assert is_deleted(f"Expires={text}", date + timedelta(seconds=1))


@pytest.mark.parametrize("text", NOT_DATES)
def test_what_is_not_a_date_never_deletes_a_cookie(text) -> None:
    assert not is_deleted(f"Expires={text}", datetime.max.replace(tzinfo=UTC))


def test_random_headers_never_raise_and_never_give_a_cookie_that_is_not_there() -> None:
    pieces = [
        *";;;;====  \t\t,\"\\$'{}é\0\x01\x7f\r\n\xa0\u0660", "sid", "PHPSESSID", "Secure",
        "HttpOnly", "SameSite=None", "Path=", "Domain=", "Priority=High", "Partitioned",
        "Max-Age=", "0", "-", "9" * 5000, "Expires=", PAST, "31 Feb 2026 99:99:99", "1:1:1", "Jan",
    ]  # fmt: skip
    generator = random.Random(6265)
    names = set()
    for _ in range(20_000):
        header = "".join(generator.choices(pieces, k=generator.randint(0, 12)))
        written = re.match(r"[ \t]*([^;=]*?)[ \t]*=", header)  # the text before the first "="

        found = read_cookie(header, URL, NOW)

        if written and written[1]:
            assert isinstance(found, CookieObservation) and found.name == written[1], ascii(header)
            names.add(found.name)
        else:
            assert describe(found) == (EMPTY_NAME if written else NO_EQUAL_SIGN), ascii(header)
    assert len(names) > 1000


def test_known_attributes_in_a_random_order_have_exactly_their_effect() -> None:
    effects: dict[str, dict[str, object]] = {
        "Secure": {"secure": True},
        "SECURE=no": {"secure": True},
        "HttpOnly": {"http_only": True},
        "httponly =": {"http_only": True},
        "Path=/a": {"path": "/a"},
        "path = /b": {"path": "/b"},
        "Path=c": {"path": None},
        "Domain=.A.example": {"domain": "a.example"},
        "domain=b.example": {"domain": "b.example"},
        "SameSite=Lax": {"same_site": "lax"},
        "samesite=NONE": {"same_site": "none"},
        "SameSite=x": {"same_site": None},
        # No effect at all.
        **dict.fromkeys(["", "=", "=x", "Domain=", "Partitioned", "Priority=High", "sid=x"], {}),
    }
    generator = random.Random(6265)
    nothing = dataclasses.asdict(CookieObservation("sid", URL, None, None, False, False, None))
    for _ in range(5_000):
        attributes = generator.choices(list(effects), k=generator.randint(0, 8))
        expected = nothing.copy()
        for attribute in attributes:
            expected |= effects[attribute]
        header = generator.choice([";", "; ", " \t; "]).join(["sid=v", *attributes])

        found = read_cookie(header, URL, NOW)

        assert dataclasses.asdict(found) == expected, header


@pytest.mark.parametrize("unit", [";", "=", ";=", " ", "1 ", "9"])
@pytest.mark.parametrize("start", ["", "a=b", "a=b; Expires=", "a=b; Max-Age="])
def test_a_very_long_header_is_read_in_a_linear_time(start, unit) -> None:
    header = start + unit * (1_000_000 // len(unit))
    began = time.perf_counter()
    read_cookie(header, URL, NOW)
    # One second at most. Copying the rest of the header at each ";" would take about a minute.
    assert time.perf_counter() - began < 10


def response(*headers: str, url: str = URL) -> TargetResponse:
    fields = httpx.Headers([(b"set-cookie", header.encode()) for header in headers])
    return TargetResponse(200, fields, httpx.URL(url), b"")


def test_each_header_gives_one_cookie_or_one_reason_with_its_address() -> None:
    old = "https://lab.example/old"

    cookies, unreadable = collect_cookies(
        [response("a=1", "broken", url=old), response("=v", "b=2; Max-Age=0", "a=3")], NOW
    )

    assert [(cookie.name, cookie.source_url, cookie.deleted) for cookie in cookies] == [
        ("a", old, False),
        ("b", URL, True),
        ("a", URL, False),
    ]
    assert unreadable == (
        UnreadableCookie(old, UnreadableReason.NO_EQUAL_SIGN),
        UnreadableCookie(URL, UnreadableReason.EMPTY_NAME),
    )


def technologies(header: str) -> list[tuple[str, str | None, Confidence]]:
    cookies, _ = collect_cookies([response(header)], NOW)
    page = ReconObservation(HttpObservation(URL, 200, (), b"", (), None), cookies)
    found = FingerprintEngine().detect([page])
    return [(component.name, component.version, component.confidence) for component in found]


@pytest.mark.parametrize(
    ("cookie", "technology"),
    [
        ("PHPSESSID", "php"),
        ("phpbb3_lab_sid", "phpbb"),
        ("xf_session", "xenforo"),
        ("pma_lang", "phpmyadmin"),
    ],
)
@pytest.mark.parametrize("end", ["; Partitioned", ";; Secure", "; Expires=1 Jan 2030 0:0:0 UTC"])
def test_a_cookie_that_was_lost_names_its_technology_without_a_version(
    cookie, technology, end
) -> None:
    assert technologies(f"{cookie}=v; Path=/{end}") == [(technology, None, Confidence.POSSIBLE)]


def test_only_the_name_of_the_cookie_names_a_technology() -> None:
    assert technologies("a=1; PHPSESSID=v") == []  # it was read as a second cookie
    assert technologies("a=PHPSESSID=v") == []
    assert technologies("PHPSESSID=gone; Max-Age=0") == [("php", None, Confidence.POSSIBLE)]
