import pytest

from patchwork.safety.rate_limiter import AsyncRateLimiter


@pytest.mark.asyncio
async def test_rate_limiter_spaces_requests_with_a_simulated_clock() -> None:
    now = 0.0
    sleeps: list[float] = []

    def clock() -> float:
        return now

    async def sleep(delay: float) -> None:
        nonlocal now
        sleeps.append(delay)
        now += delay

    limiter = AsyncRateLimiter(2, clock=clock, sleeper=sleep)
    await limiter.acquire()
    await limiter.acquire()
    await limiter.acquire()

    assert sleeps == [0.5, 0.5]
    assert now == 1.0


def test_rate_limiter_rejects_a_non_positive_rate() -> None:
    with pytest.raises(ValueError, match="strictement positif"):
        AsyncRateLimiter(0)
