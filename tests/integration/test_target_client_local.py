import ssl
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import trustme

from patchwork.config import ScanLimits
from patchwork.safety.client import TargetClient
from tests.fakes import FakeResolver

pytestmark = pytest.mark.integration


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = f"{self.headers['Host']}|{self.headers['User-Agent']}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def http_server() -> Iterator[tuple[ThreadingHTTPServer, threading.Thread]]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, thread
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.asyncio
async def test_real_http_connection_uses_the_validated_address(
    http_server: tuple[ThreadingHTTPServer, threading.Thread],
) -> None:
    server, _ = http_server
    port = server.server_address[1]
    async with TargetClient(
        limits=ScanLimits(requests_per_second=10),
        allow_private=True,
        resolver=FakeResolver(("127.0.0.1",)),
    ) as client:
        response = await client.get(f"http://lab.test:{port}/")

    host, user_agent = response.content.decode().split("|")
    assert host == f"lab.test:{port}"
    assert user_agent.startswith("Patchwork/")


@pytest.mark.asyncio
async def test_real_tls_connection_keeps_the_original_sni_and_certificate_hostname(
    http_server: tuple[ThreadingHTTPServer, threading.Thread],
) -> None:
    server, _ = http_server
    ca = trustme.CA()
    certificate = ca.issue_cert("lab.test")
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    certificate.configure_cert(server_context)
    server.socket = server_context.wrap_socket(server.socket, server_side=True)

    client_context = ssl.create_default_context()
    ca.configure_trust(client_context)
    port = server.server_address[1]
    async with TargetClient(
        limits=ScanLimits(requests_per_second=10),
        allow_private=True,
        verify=client_context,
        resolver=FakeResolver(("127.0.0.1",)),
    ) as client:
        response = await client.get(f"https://lab.test:{port}/")

    assert response.status_code == 200
    assert response.content.decode().startswith(f"lab.test:{port}|Patchwork/")
