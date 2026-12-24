from collections.abc import Callable
from html.parser import HTMLParser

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
