"""``Retry-After``: a number of seconds or a date. An unreadable value is never an error."""

import math
from datetime import UTC, datetime

import pytest

from patchwork.retry_after import parse_retry_after

NOW = datetime(2026, 12, 5, 12, 0, 0, tzinfo=UTC)
VALUES = {
    "absent": (None, None),
    "seconds": (" 12 ", 12.0),
    "zero": ("0", 0.0),
    "too large for a float": ("9" * 400, math.inf),
    "too large for an integer": ("9" * 5000, math.inf),
    "date": ("Sat, 05 Dec 2026 12:00:30 GMT", 30.0),
    "date without a time zone": ("Sat, 05 Dec 2026 12:00:30 -0000", 30.0),
    "past date": ("Sat, 05 Dec 2026 11:00:00 GMT", 0.0),
    "time zone too far east": ("Sat, 05 Dec 2026 12:00:30 +99999999999999999", None),
    "time zone too far west": ("Sat, 05 Dec 2026 12:00:30 -99999999999999", None),
    "date that does not exist": ("Tue, 31 Feb 2026 12:00:30 GMT", None),
    "negative number": ("-5", None),
    "digit that is not in ASCII": ("\u00b2", None),
    "empty": ("", None),
    "text": ("later", None),
}


@pytest.mark.parametrize(("value", "seconds"), VALUES.values(), ids=VALUES)
def test_the_wait_is_read_or_ignored(value: str | None, seconds: float | None) -> None:
    assert parse_retry_after(value, now=lambda: NOW) == seconds


def test_a_date_is_compared_with_the_current_time() -> None:
    assert parse_retry_after("Fri, 01 Jan 9999 00:00:00 GMT") > 1e9
    assert parse_retry_after("Thu, 01 Jan 1970 00:00:00 GMT") == 0.0
