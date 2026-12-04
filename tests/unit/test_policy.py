import asyncio
import socket

import httpx
import pytest

from patchwork.safety.errors import InvalidTargetError, RedirectPolicyError
from patchwork.safety.policy import (
    HostResolver,
    TargetPolicy,
    effective_port,
    host_header,
    origin,
)


@pytest.mark.asyncio
async def test_literal_ip_does_not_require_dns() -> None:
    assert await HostResolver().resolve("127.0.0.1", 80) == ("127.0.0.1",)


@pytest.mark.asyncio
async def test_hostname_resolution_returns_unique_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Loop:
        async def getaddrinfo(self, host: str, port: int, *, type: int) -> list[tuple[object, ...]]:
            assert (host, port, type) == ("example.com", 443, socket.SOCK_STREAM)
            return [
                (None, None, None, None, ("93.184.216.34", port)),
                (None, None, None, None, ("93.184.216.34", port)),
            ]

    monkeypatch.setattr(asyncio, "get_running_loop", lambda: Loop())
    assert await HostResolver().resolve("example.com", 443) == ("93.184.216.34",)


@pytest.mark.asyncio
@pytest.mark.parametrize("results", [[], "error"])
async def test_hostname_resolution_errors(
    monkeypatch: pytest.MonkeyPatch, results: list[object] | str
) -> None:
    class Loop:
        async def getaddrinfo(self, host: str, port: int, *, type: int) -> list[object]:
            if results == "error":
                raise socket.gaierror("not found")
            return []

    monkeypatch.setattr(asyncio, "get_running_loop", lambda: Loop())
    with pytest.raises(InvalidTargetError):
        await HostResolver().resolve("example.com", 443)


def test_default_policy_and_origin_helpers() -> None:
    policy = TargetPolicy()
    url = httpx.URL("https://example.com:8443/path")

    assert policy.allow_private is False
    assert origin(url) == ("https", "example.com", 8443)
    assert effective_port(httpx.URL("http://example.com")) == 80
    assert host_header(url) == "example.com:8443"
    assert host_header(httpx.URL("http://[::1]")) == "[::1]"


def test_effective_port_rejects_an_unknown_scheme() -> None:
    with pytest.raises(InvalidTargetError):
        effective_port(httpx.URL("ftp://example.com"))


def test_redirect_validation_rejects_invalid_credentials() -> None:
    policy = TargetPolicy()
    with pytest.raises(RedirectPolicyError):
        policy.validate_redirect(
            httpx.URL("https://example.com"),
            "https://user:password@example.com/private",
        )
