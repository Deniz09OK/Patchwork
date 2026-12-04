import pytest
from pydantic import ValidationError

from patchwork.config import ScanLimits


def test_default_limits_match_the_documented_values() -> None:
    limits = ScanLimits()

    assert limits.requests_per_second == 2.0
    assert limits.max_concurrent_requests == 2
    assert limits.max_pages == 25
    assert limits.max_depth == 2
    assert limits.request_timeout_seconds == 10.0
    assert limits.scan_duration_seconds == 300
    assert limits.max_response_bytes == 2 * 1024 * 1024


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("requests_per_second", 10.01),
        ("max_concurrent_requests", 6),
        ("max_pages", 101),
        ("max_depth", 4),
        ("request_timeout_seconds", 30.01),
        ("scan_duration_seconds", 901),
        ("max_response_bytes", 5 * 1024 * 1024 + 1),
    ],
)
def test_limits_reject_values_above_the_hard_ceiling(field: str, value: float | int) -> None:
    with pytest.raises(ValidationError):
        ScanLimits(**{field: value})


def test_limits_can_be_lowered_but_not_mutated_after_creation() -> None:
    limits = ScanLimits(max_pages=5, requests_per_second=0.5)

    assert limits.max_pages == 5
    assert limits.requests_per_second == 0.5
    with pytest.raises(ValidationError):
        limits.max_pages = 10
