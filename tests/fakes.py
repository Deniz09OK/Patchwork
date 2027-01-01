import json
import socket
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import TCPServer

import httpx

from patchwork.safety.policy import HostResolver


class FakeResolver(HostResolver):
    def __init__(self, *responses: tuple[str, ...]) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, int]] = []

    async def resolve(self, host: str, port: int) -> tuple[str, ...]:
        self.calls.append((host, port))
        if len(self.responses) > 1:
            return self.responses.pop(0)
        return self.responses[0]


class RecordingTransport(httpx.AsyncBaseTransport):
    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        self.handler = handler
        self.requests: list[httpx.Request] = []
        self.closed = False

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)

    async def aclose(self) -> None:
        self.closed = True


# The ports of the fake AI servers of the current test: conftest.py refuses the other ones.
FAKE_AI_PORTS: set[int] = set()


class _Server(ThreadingHTTPServer):
    daemon_threads = False  # the end waits for them

    def server_bind(self) -> None:
        TCPServer.server_bind(self)  # HTTPServer also asks for the name of the address: slow


class FakeAIServer:
    """An HTTP server on 127.0.0.1, in a thread. ``answers`` gives the answer of each request, in
    order (the last one is repeated): a status, a body and headers. It never is a real AI.
    """

    def __init__(self, *answers: tuple[int, object, dict[str, str]], delay: float = 0) -> None:
        self.requests: list[tuple[str, str, dict[str, str], bytes]] = []
        fake, remaining = self, list(answers)

        class Handler(BaseHTTPRequestHandler):
            def answer(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                headers = {name.lower(): value for name, value in self.headers.items()}
                fake.requests.append((self.command, self.path, headers, body))
                time.sleep(delay)
                status, content, extra = remaining.pop(0) if len(remaining) > 1 else remaining[0]
                data = content if isinstance(content, bytes) else json.dumps(content).encode()
                try:
                    self.send_response(status)
                    for name, value in {"Content-Type": "application/json", **extra}.items():
                        self.send_header(name, value)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:  # the client left before the end, as it must sometimes
                    pass

            do_GET = do_POST = answer  # noqa: N815

            def log_message(self, *arguments: object) -> None:
                pass

        self._server = _Server(("127.0.0.1", 0), Handler)
        self.port = int(self._server.server_address[1])
        FAKE_AI_PORTS.add(self.port)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def lines(self) -> list[str]:
        return [f"{method} {path}" for method, path, _, _ in self.requests]

    def __enter__(self) -> "FakeAIServer":
        threading.Thread(target=self._server.serve_forever, args=(0.02,), daemon=True).start()
        return self

    def __exit__(self, *arguments: object) -> None:
        self._server.shutdown()
        self._server.server_close()


@contextmanager
def stopped_ai_server() -> Iterator[str]:
    """The address of an AI server that is stopped: it refuses every connection.

    The port stays taken without listening, so that no other program can answer on it.
    """
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        port = int(taken.getsockname()[1])
        FAKE_AI_PORTS.add(port)
        yield f"http://127.0.0.1:{port}"


def nvd_page(
    vulnerabilities: list[dict], *, start: int = 0, total: int | None = None
) -> dict[str, object]:
    """Réponse NVD 2.0 avec son enveloppe de pagination (page seule, sauf ``total`` explicite)."""
    return {
        "resultsPerPage": len(vulnerabilities),
        "startIndex": start,
        "totalResults": start + len(vulnerabilities) if total is None else total,
        "vulnerabilities": vulnerabilities,
    }


async def no_sleep(seconds: float) -> None:
    """Sleeper de test : n'attend pas réellement."""


class RecordingSleeper:
    def __init__(self) -> None:
        self.delays: list[float] = []

    async def __call__(self, seconds: float) -> None:
        self.delays.append(seconds)


def give_up_on_sections(monkeypatch) -> None:
    """Makes ``html.parser`` raise on every ``<![`` section but CDATA, as some releases of Python
    3.12 do on a malformed one. Later releases never raise: without this, they would check nothing.
    """
    original = HTMLParser.parse_html_declaration

    def give_up(parser: HTMLParser, i: int) -> int:
        if parser.rawdata.startswith("<![", i) and not parser.rawdata.startswith("<![CDATA[", i):
            raise AssertionError("expected name token")
        return original(parser, i)

    monkeypatch.setattr(HTMLParser, "parse_html_declaration", give_up)
