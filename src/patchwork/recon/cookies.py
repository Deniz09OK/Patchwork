"""Reads a ``Set-Cookie`` header as section 5.2 of RFC 6265 does.

``http.cookies.SimpleCookie`` is not made for this: one attribute that it does not know
(``Partitioned``) makes it lose the cookie, or gives a cookie that does not exist
(``Priority=High``), and the result depends on the version of Python.

``SameSite`` is not in the RFC: its rule comes from the draft of the next version (6265bis).
"""

import re
from collections.abc import Iterable
from datetime import UTC, datetime

from patchwork.models import CookieObservation, UnreadableCookie, UnreadableReason
from patchwork.safety.client import TargetResponse

_SPACES = " \t"  # without an argument, str.strip() also removes control characters
_INTEGER = re.compile(r"-?[0-9]+")  # int() refuses more than 4300 digits
_DATE_DELIMITERS = re.compile(r"[\t\x20-\x2f\x3b-\x40\x5b-\x60\x7b-\x7e]+")
_TIME = re.compile(r"([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})(?![0-9])")
_DAY = re.compile(r"([0-9]{1,2})(?![0-9])")
_YEAR = re.compile(r"([0-9]{2,4})(?![0-9])")
_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")


def collect_cookies(
    responses: Iterable[TargetResponse], now: datetime
) -> tuple[tuple[CookieObservation, ...], tuple[UnreadableCookie, ...]]:
    """The cookies of these responses, and the headers that give none."""
    read = [
        read_cookie(header, str(response.url), now)
        for response in responses
        for header in response.headers.get_list("set-cookie")
    ]
    return (
        tuple(item for item in read if isinstance(item, CookieObservation)),
        tuple(item for item in read if isinstance(item, UnreadableCookie)),
    )


def read_cookie(header: str, url: str, now: datetime) -> CookieObservation | UnreadableCookie:
    """Reads one header: it gives one cookie, or a reason. The value of the cookie is not kept."""
    pair, _, attributes = header.partition(";")
    if "=" not in pair:
        return UnreadableCookie(url, UnreadableReason.NO_EQUAL_SIGN)
    name = pair[: pair.index("=")].strip(_SPACES)
    if not name:
        return UnreadableCookie(url, UnreadableReason.EMPTY_NAME)

    # The last attribute of each name wins. An unknown attribute has no effect.
    domain = path = same_site = None
    secure = http_only = expired = False
    ended_by_age: bool | None = None
    for attribute in attributes.split(";"):
        key, _, text = attribute.partition("=")
        text = text.strip(_SPACES)
        match key.strip(_SPACES).lower():
            case "secure":
                secure = True
            case "httponly":
                http_only = True
            case "domain" if text:
                domain = text.removeprefix(".").lower()
            case "path":
                path = text if text.startswith("/") else None  # None: the default path of the RFC
            case "samesite":
                same_site = text.lower() if text.lower() in ("lax", "strict", "none") else None
            case "max-age" if _INTEGER.fullmatch(text):
                ended_by_age = text.startswith("-") or not text.strip("0")
            case "expires" if (date := _read_date(text)) is not None:
                expired = date < now
    return CookieObservation(
        name=name,
        source_url=url,
        domain=domain or None,
        path=path,
        secure=secure,
        http_only=http_only,
        same_site=same_site,
        deleted=expired if ended_by_age is None else ended_by_age,  # Max-Age wins over Expires
    )


def _read_date(text: str) -> datetime | None:
    """The date of ``Expires`` (section 5.1.1): each part is known by its form, not by its place."""
    time = day = month = year = None
    for token in _DATE_DELIMITERS.split(text):
        if time is None and (found := _TIME.match(token)):
            time = found
        elif day is None and (found := _DAY.match(token)):
            day = int(found[1])
        elif month is None and token[:3].lower() in _MONTHS:
            month = _MONTHS.index(token[:3].lower()) + 1
        elif year is None and (found := _YEAR.match(token)):
            year = int(found[1])
    if time is None or day is None or month is None or year is None:
        return None
    if year < 100:
        year += 1900 if year >= 70 else 2000
    if year < 1601:
        return None
    hour, minute, second = (int(part) for part in time.groups())
    try:
        return datetime(year, month, day, hour, minute, second, tzinfo=UTC)
    except ValueError:  # this date does not exist: 31 February, or 24:00:00
        return None
