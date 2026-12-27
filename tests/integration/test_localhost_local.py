"""``http://localhost`` when the server only listens on ``127.0.0.1``, with real connections."""

import re
import socket

import pytest
from typer.testing import CliRunner

from patchwork.cli import app
from tests.integration.test_scan_active_local import (
    PROBE_PATHS,
    Lab,
    clean_routes,
    exposed_routes,
    probe_hits,
    serve,
)

pytestmark = pytest.mark.integration


@pytest.fixture(autouse=True)
def ipv6_first(monkeypatch) -> None:
    """The system gives ``::1`` before ``127.0.0.1``, as Windows does. No other name is resolved."""
    real = socket.getaddrinfo

    def answer(host, port, *args, **kwargs):
        if host == "localhost":
            return [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
            ]
        assert re.fullmatch(r"[0-9.:]+", str(host)), f"unexpected resolution: {host!r}"
        return real(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", answer)


def scan(lab: Lab, mode: str):
    target = f"http://localhost:{lab.server_address[1]}"
    arguments = ["scan", target, "--i-am-authorized", "--allow-private", "--mode", mode]
    return CliRunner().invoke(app, [*arguments, "--max-pages", "3"])


def test_a_passive_scan_reaches_the_server() -> None:
    with serve(clean_routes()) as lab:
        result = scan(lab, "passive")

    assert result.exit_code == 0, result.output
    assert "page(s) explored" in result.output and "/" in lab.paths()
    assert "unreachable" not in result.output


def test_an_active_scan_sends_its_probes() -> None:
    with serve(exposed_routes()) as lab:
        result = scan(lab, "active-safe")

    assert result.exit_code == 0, result.output
    assert set(probe_hits(lab)) == PROBE_PATHS
    assert "Probe git-head — exposed" in result.output
