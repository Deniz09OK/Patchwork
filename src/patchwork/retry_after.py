"""``Retry-After`` header (RFC 9110, section 10.2.3), shared by ``safety/`` and ``cve/``."""

from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime


def parse_retry_after(
    value: str | None, *, now: Callable[[], datetime] | None = None
) -> float | None:
    """The requested wait in seconds, or None if the header is absent or cannot be read.

    A number that is too large for a float gives infinity: the wait is only "very long".
    """
    if value is None:
        return None
    value = value.strip()
    if value.isascii() and value.isdigit():
        return float(value)
    try:
        moment = parsedate_to_datetime(value)
    except (TypeError, ValueError, OverflowError):  # not a date, or an impossible time zone
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    current = now() if now is not None else datetime.now(UTC)
    return max(0.0, (moment - current).total_seconds())
