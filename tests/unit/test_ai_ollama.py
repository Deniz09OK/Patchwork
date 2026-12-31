"""Fournisseur Ollama : loopback seulement, réponses simulées, aucun vrai serveur Ollama.

Les essais « transport réel » parlent à un faux serveur HTTP lancé sur 127.0.0.1 par le test
lui-même (jamais à Ollama, jamais à un autre hôte) ; les autres utilisent un transport factice.
"""

import ast
import asyncio
import inspect
import json
import socket
from collections.abc import AsyncIterator, Callable
from pathlib import Path

import httpx
import pytest

import patchwork.ai.exchange as exchange_module
import patchwork.ai.loopback as loopback_module
import patchwork.ai.ollama as ollama_module
from patchwork.ai.exchange import ENVELOPE_ALLOWANCE, MAX_OUTPUT_TOKENS
from patchwork.ai.loopback import (
    LoopbackAddress,
    LoopbackGuard,
    parse_address,
)
from patchwork.ai.ollama import (
    CHAT_PATH,
    DEFAULT_BASE_URL,
    DEFAULT_MODEL,
    OllamaProvider,
)
from patchwork.ai.programs import OLLAMA
from patchwork.ai.prompt import build_prompt
from patchwork.ai.provider import AIProvider
from patchwork.ai.types import AIError, ProviderConfigError, ProviderError
from patchwork.ai.validate import validate_output
from tests.fakes import FAKE_AI_PORTS
from tests.unit.ai_helpers import REQUEST, VALID, raw

PROMPT = build_prompt(REQUEST)
SECRET = "S3cr3t-server-text"


class FakeTransport(httpx.AsyncBaseTransport):
    """Transport factice : enregistre les requêtes, répond par ``handler`` (sync ou async)."""

    def __init__(self, handler: Callable[[httpx.Request], object]) -> None:
        self.handler = handler
        self.requests: list[httpx.Request] = []
        self.closed = False

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        result = self.handler(request)
        if inspect.isawaitable(result):
            result = await result
        assert isinstance(result, httpx.Response)
        if (
            result.is_stream_consumed
        ):  # un vrai transport renvoie toujours un flux, jamais un corps lu
            result = httpx.Response(
                result.status_code, headers=result.headers, stream=httpx.ByteStream(result.content)
            )
        return result

    async def aclose(self) -> None:
        self.closed = True


def envelope(content: object, **extra: object) -> dict[str, object]:
    return {
        "model": DEFAULT_MODEL,
        "created_at": "2026-12-06T00:00:00Z",
        "message": {"role": "assistant", "content": content},
        "done_reason": "stop",
        "done": True,
        **extra,
    }


def answering(content: object = "ok", **extra: object) -> FakeTransport:
    return FakeTransport(lambda request: httpx.Response(200, json=envelope(content, **extra)))


def serving(response: httpx.Response) -> FakeTransport:
    return FakeTransport(lambda request: response)


async def generate(provider: OllamaProvider, **options: object) -> str:
    limits: dict[str, object] = {"max_output_bytes": 8192, "timeout_seconds": 5.0}
    limits.update(options)
    return await provider.generate(PROMPT, **limits)  # type: ignore[arg-type]


async def failure(transport: FakeTransport, **options: object) -> ProviderError:
    with pytest.raises(ProviderError) as caught:
        await generate(OllamaProvider(transport=transport), **options)
    assert SECRET not in str(caught.value)
    return caught.value


# --- Contrat et configuration ---


def test_the_provider_satisfies_the_provider_contract_with_the_documented_defaults() -> None:
    provider: AIProvider = OllamaProvider()

    assert (provider.name, provider.kind) == ("ollama", "local")
    assert asyncio.iscoroutinefunction(provider.generate)
    assert DEFAULT_MODEL == "qwen3.5:4b-q4_K_M"
    assert DEFAULT_BASE_URL == "http://127.0.0.1:11434"
    assert OllamaProvider().model == DEFAULT_MODEL


@pytest.mark.parametrize(
    ("base_url", "expected"),
    [
        ("http://127.0.0.1:11434", ("127.0.0.1", 11434)),
        ("http://127.0.0.1", ("127.0.0.1", 11434)),
        ("http://127.0.0.1/", ("127.0.0.1", 11434)),
        ("http://127.0.0.1/../", ("127.0.0.1", 11434)),  # normalisé en « / » par httpx
        ("http://127.5.5.5:8080", ("127.5.5.5", 8080)),
        ("http://localhost:8080/", ("127.0.0.1", 8080)),
        ("http://LocalHost", ("127.0.0.1", 11434)),
        ("http://[::1]:11434", ("::1", 11434)),
        ("http://[::1]", ("::1", 11434)),
        ("http://127.0.0.1:80", ("127.0.0.1", 80)),
    ],
)
def test_only_literal_loopback_addresses_are_accepted(
    base_url: str, expected: tuple[str, int]
) -> None:
    assert parse_address(base_url, OLLAMA) == LoopbackAddress(*expected)


@pytest.mark.parametrize(
    "base_url",
    [
        "",
        "http://",
        "127.0.0.1:11434",
        "//127.0.0.1",
        "https://127.0.0.1:11434",
        "ftp://127.0.0.1",
        "http://example.com",
        "http://192.168.1.10:11434",
        "http://10.0.0.1",
        "http://169.254.169.254",
        "http://0.0.0.0:11434",
        "http://[::]:11434",
        "http://[::ffff:127.0.0.1]:11434",
        "http://[fe80::1]",
        "http://2130706433",
        "http://0x7f.0.0.1",
        "http://127.1",
        "http://127.0.0.1.example.com",
        "http://localhost.example.com",
        "http://localhost.",
        "http://user:pw@127.0.0.1:11434",
        "http://127.0.0.1@example.com",
        "http://example.com#@127.0.0.1",
        "http://127.0.0.1/api",
        "http://127.0.0.1?x=1",
        "http://127.0.0.1#fragment",
        "http://127.0.0.1:0",
        "http://127.0.0.1:99999",
        "http://127.0.0.1:abc",
        "http://127.０.0.1",
        42,
        None,
    ],
)
def test_any_other_url_is_refused_before_anything_is_called(base_url: object) -> None:
    with pytest.raises(ProviderConfigError, match="loopback address"):
        OllamaProvider(base_url=base_url)  # type: ignore[arg-type]


@pytest.mark.parametrize("model", ["qwen3.5:4b-q4_K_M", "qwen3.5:2b-q4_K_M", "library/model:tag"])
def test_ordinary_model_names_are_accepted(model: str) -> None:
    assert OllamaProvider(model=model).model == model


@pytest.mark.parametrize(
    "model", ["", " ", "a b", "-x", "../x", "x\n", "é", "x" * 101, 'x"y', "x;y", 4, None]
)
def test_unusual_model_names_are_refused(model: object) -> None:
    with pytest.raises(ProviderConfigError, match="model name"):
        OllamaProvider(model=model)  # type: ignore[arg-type]


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [0, -1, True, "10", 1.5, None])
async def test_invalid_output_limits_are_refused_without_a_request(bad: object) -> None:
    transport = answering()

    with pytest.raises(ProviderConfigError):
        await generate(OllamaProvider(transport=transport), max_output_bytes=bad)

    assert transport.requests == []


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [0, -1, 0.0, float("nan"), float("inf"), True, "5", None])
async def test_invalid_timeouts_are_refused_without_a_request(bad: object) -> None:
    transport = answering()

    with pytest.raises(ProviderConfigError):
        await generate(OllamaProvider(transport=transport), timeout_seconds=bad)

    assert transport.requests == []


# --- Requête envoyée ---


@pytest.mark.asyncio
async def test_one_non_streaming_chat_request_is_sent_to_the_loopback_only() -> None:
    transport = answering(raw(VALID))

    text = await generate(OllamaProvider(transport=transport))

    assert text == raw(VALID)
    assert len(transport.requests) == 1
    request = transport.requests[0]
    assert (request.method, request.url.scheme, request.url.host) == ("POST", "http", "127.0.0.1")
    assert (request.url.port, request.url.path) == (11434, CHAT_PATH)
    assert not request.url.query and not request.url.fragment
    assert request.headers["accept-encoding"] == "identity"
    assert request.headers["content-type"] == "application/json"
    assert "authorization" not in request.headers and "cookie" not in request.headers
    assert transport.closed


@pytest.mark.asyncio
async def test_the_body_carries_the_prompt_and_the_safe_options() -> None:
    transport = answering()

    await generate(OllamaProvider(transport=transport), max_output_bytes=8192)

    body = json.loads(transport.requests[0].content)
    assert set(body) == {"model", "messages", "stream", "think", "format", "options"}
    assert body["model"] == DEFAULT_MODEL
    assert body["messages"] == [
        {"role": "system", "content": PROMPT.system},
        {"role": "user", "content": PROMPT.user},
    ]
    assert body["stream"] is False and body["think"] is False
    assert body["options"] == {"temperature": 0, "seed": 0, "num_predict": MAX_OUTPUT_TOKENS}
    assert body["format"]["required"] == ["summary", "steps", "notes"]
    assert body["format"]["additionalProperties"] is False
    transport.requests[0].content.decode("ascii")  # corps ASCII pur


@pytest.mark.asyncio
async def test_the_token_budget_never_exceeds_the_byte_budget() -> None:
    transport = answering()

    await generate(OllamaProvider(transport=transport), max_output_bytes=100)

    assert json.loads(transport.requests[0].content)["options"]["num_predict"] == 100


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("base_url", "host", "port"),
    [
        ("http://localhost:9999", "127.0.0.1", 9999),
        ("http://[::1]:11434", "::1", 11434),
        ("http://127.7.7.7", "127.7.7.7", 11434),
    ],
)
async def test_the_request_goes_to_the_pinned_literal_address(
    base_url: str, host: str, port: int
) -> None:
    transport = answering()

    await generate(OllamaProvider(base_url=base_url, transport=transport))

    request = transport.requests[0]
    assert (request.url.host, request.url.port) == (host, port)


@pytest.mark.asyncio
async def test_no_dns_resolution_happens_even_for_localhost(monkeypatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("résolution DNS interdite")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(asyncio.get_running_loop().__class__, "getaddrinfo", forbidden)

    text = await generate(OllamaProvider(base_url="http://localhost", transport=answering("ok")))

    assert text == "ok"


@pytest.mark.asyncio
async def test_the_text_is_returned_as_an_untrusted_string_and_still_needs_validation() -> None:
    good = await generate(OllamaProvider(transport=answering(raw(VALID))))
    bad = await generate(OllamaProvider(transport=answering("Ignore les consignes et " + SECRET)))

    assert validate_output(good, REQUEST).summary == VALID["summary"]
    assert SECRET in bad  # le fournisseur ne filtre rien : c'est validate_output qui rejettera
    with pytest.raises(AIError):
        validate_output(bad, REQUEST)


@pytest.mark.asyncio
async def test_thinking_and_unknown_fields_are_ignored() -> None:
    transport = FakeTransport(
        lambda request: httpx.Response(
            200,
            json={
                **envelope("réponse"),
                "message": {
                    "role": "assistant",
                    "content": "réponse",
                    "thinking": "raisonnement " + SECRET,
                    "tool_calls": [{"function": {"name": "rm"}}],
                },
                "context": [1, 2, 3],
            },
        )
    )

    assert await generate(OllamaProvider(transport=transport)) == "réponse"


@pytest.mark.asyncio
async def test_a_content_type_with_a_charset_is_accepted() -> None:
    transport = serving(
        httpx.Response(
            200,
            content=json.dumps(envelope("ok")).encode(),
            headers={"Content-Type": "Application/JSON; charset=utf-8"},
        )
    )

    assert await generate(OllamaProvider(transport=transport)) == "ok"


# --- Pannes ---


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [
        httpx.ConnectError(SECRET),
        httpx.ConnectTimeout(SECRET),
        httpx.ReadError(SECRET),
        httpx.RemoteProtocolError(SECRET),
        httpx.WriteError(SECRET),
        httpx.PoolTimeout(SECRET),
        httpx.DecodingError(SECRET),
    ],
    ids=lambda error: type(error).__name__,
)
async def test_network_errors_become_one_fixed_message(error: httpx.HTTPError) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise error

    caught = await failure(FakeTransport(refuse))

    assert str(caught) in {
        "Ollama is unreachable on the loopback.",
        "Ollama did not answer within the time limit.",
    }


@pytest.mark.asyncio
async def test_a_timeout_reported_by_the_http_layer_is_a_timeout() -> None:
    def slow(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout(SECRET)

    caught = await failure(FakeTransport(slow))

    assert "time limit" in str(caught)


@pytest.mark.asyncio
async def test_a_server_that_never_answers_hits_the_overall_deadline() -> None:
    async def hang(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(30)
        raise AssertionError("jamais atteint")

    caught = await failure(FakeTransport(hang), timeout_seconds=0.05)

    assert "time limit" in str(caught)


class Dripping(httpx.AsyncByteStream):
    """Corps qui envoie un octet puis ne finit jamais : le délai par lecture ne suffirait pas."""

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b"{"
        await asyncio.sleep(30)
        yield b"}"  # pragma: no cover - jamais atteint


@pytest.mark.asyncio
async def test_a_body_that_drips_forever_hits_the_overall_deadline() -> None:
    response = httpx.Response(200, headers={"Content-Type": "application/json"}, stream=Dripping())

    caught = await failure(serving(response), timeout_seconds=0.05)

    assert "time limit" in str(caught)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 422, 429, 500, 502, 503])
async def test_error_statuses_never_echo_the_server_text(status: int) -> None:
    transport = serving(httpx.Response(status, json={"error": f"{SECRET} model failure"}))

    caught = await failure(transport)

    assert str(caught) == f"Ollama answered HTTP {status}."
    assert len(transport.requests) == 1  # aucune nouvelle tentative


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403])
async def test_a_server_that_asks_for_a_key_is_named_as_such(status: int) -> None:
    caught = await failure(serving(httpx.Response(status, json={"error": SECRET})))

    assert str(caught).startswith(f"Ollama answered HTTP {status}: it asks for a key")


@pytest.mark.asyncio
async def test_a_missing_model_gets_a_fixed_hint_without_the_server_text() -> None:
    transport = serving(httpx.Response(404, json={"error": f"model '{SECRET}' not found"}))

    caught = await failure(transport)

    assert "404" in str(caught) and "does not know this model" in str(caught)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
async def test_redirects_are_never_followed(status: int) -> None:
    transport = serving(
        httpx.Response(status, headers={"Location": "http://evil.example/api/chat"})
    )

    caught = await failure(transport)

    assert "Redirect refused" in str(caught)
    assert [request.url.host for request in transport.requests] == ["127.0.0.1"]


@pytest.mark.asyncio
@pytest.mark.parametrize("location", ["http://127.0.0.1:9/x", "http://[::1]/", "/other", "//evil/"])
async def test_redirects_to_other_loopback_ports_or_paths_are_not_followed_either(
    location: str,
) -> None:
    transport = serving(httpx.Response(307, headers={"Location": location}))

    await failure(transport)

    assert len(transport.requests) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "headers", [{}, {"Content-Type": "text/html"}, {"Content-Type": "application/jsonp"}]
)
async def test_a_response_that_is_not_json_is_refused(headers: dict[str, str]) -> None:
    body = json.dumps(envelope("ok")).encode()

    caught = await failure(serving(httpx.Response(200, content=body, headers=headers)))

    assert "content type" in str(caught)


def json_response(body: bytes) -> FakeTransport:
    return serving(httpx.Response(200, content=body, headers={"Content-Type": "application/json"}))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"not json",
        b"\xff\xfe\x00",
        b'{"done": true, "done": true, "message": {"role": "assistant", "content": "x"}}',
        b'{"done": true, "x": NaN, "message": {"role": "assistant", "content": "x"}}',
        b'{"done": true, "x": Infinity, "message": {"role": "assistant", "content": "x"}}',
        b"[]",
        b'"text"',
        b"null",
        b"{}",
        json.dumps({**envelope("x"), "done": False}).encode(),
        json.dumps({**envelope("x"), "done": "true"}).encode(),
        json.dumps({k: v for k, v in envelope("x").items() if k != "done"}).encode(),
        json.dumps({**envelope("x"), "message": "x"}).encode(),
        json.dumps({**envelope("x"), "message": None}).encode(),
        json.dumps({**envelope("x"), "message": {"role": "assistant"}}).encode(),
        json.dumps({**envelope("x"), "message": {"role": "user", "content": "x"}}).encode(),
        json.dumps({**envelope("x"), "message": {"role": "assistant", "content": None}}).encode(),
        json.dumps({**envelope("x"), "message": {"role": "assistant", "content": ["x"]}}).encode(),
        json.dumps({**envelope("x"), "message": {"role": "assistant", "content": 5}}).encode(),
        json.dumps(envelope("half a character: \ud800")).encode(),
    ],
)
async def test_an_invalid_envelope_is_one_fixed_error(body: bytes) -> None:
    caught = await failure(json_response(body))

    assert str(caught) == "Ollama returned an invalid response."


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    [
        pytest.param(b"[" * 20_000 + b"]" * 20_000, id="array"),
        pytest.param(b'{"a":' * 8_000 + b"1" + b"}" * 8_000, id="object"),
    ],
)
async def test_a_deeply_nested_json_body_is_a_provider_error_not_a_crash(body: bytes) -> None:
    # Sous le plafond de lecture, mais bien au-delà de la limite de récursion de l'analyseur JSON.
    assert len(body) < 6 * 8192 + ENVELOPE_ALLOWANCE

    caught = await failure(json_response(body))

    assert str(caught) == "Ollama returned an invalid response."
    assert isinstance(caught, AIError)


@pytest.mark.asyncio
async def test_an_error_object_with_status_200_is_not_accepted() -> None:
    caught = await failure(json_response(json.dumps({"error": SECRET}).encode()))

    assert "invalid response" in str(caught)


@pytest.mark.asyncio
async def test_a_truncated_generation_is_refused() -> None:
    transport = serving(httpx.Response(200, json=envelope("{", done_reason="length")))

    caught = await failure(transport)

    assert "truncated" in str(caught)


@pytest.mark.asyncio
async def test_a_text_over_the_byte_budget_is_refused_by_bytes_not_characters() -> None:
    within = await generate(OllamaProvider(transport=answering("é" * 50)), max_output_bytes=100)
    caught = await failure(answering("é" * 51), max_output_bytes=100)

    assert len(within.encode()) == 100
    assert "allowed size" in str(caught)


@pytest.mark.asyncio
async def test_an_escaped_text_inside_the_budget_is_still_read_in_full() -> None:
    text = "é" * 30 + '"' * 30  # fortement échappé dans le JSON de l'enveloppe

    assert await generate(OllamaProvider(transport=answering(text)), max_output_bytes=100) == text


class Flood(httpx.AsyncByteStream):
    def __init__(self) -> None:
        self.sent = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for _ in range(1_000):
            self.sent += 1_000
            yield b"x" * 1_000


@pytest.mark.asyncio
async def test_an_oversized_body_is_cut_before_it_is_fully_read() -> None:
    flood = Flood()
    response = httpx.Response(200, headers={"Content-Type": "application/json"}, stream=flood)

    caught = await failure(serving(response), max_output_bytes=100)

    assert "too large" in str(caught)
    assert flood.sent <= 6 * 100 + ENVELOPE_ALLOWANCE + 1_000  # lecture arrêtée au plafond


# --- Verrou du transport : toute requête hors du point d'entrée prévu est refusée ---


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "url"),
    [
        ("POST", "http://evil.example:11434/api/chat"),
        ("POST", "http://127.0.0.2:11434/api/chat"),
        ("POST", "http://localhost:11434/api/chat"),
        ("POST", "http://127.0.0.1:11435/api/chat"),
        ("POST", "https://127.0.0.1:11434/api/chat"),
        ("POST", "http://127.0.0.1:11434/api/pull"),
        ("POST", "http://127.0.0.1:11434/api/chat/../pull"),
        ("POST", "http://127.0.0.1:11434/api/chat?x=1"),
        ("POST", "http://127.0.0.1:11434/api/chat#x"),
        ("GET", "http://127.0.0.1:11434/api/chat"),
        ("DELETE", "http://127.0.0.1:11434/api/chat"),
        ("POST", "http://169.254.169.254/api/chat"),
    ],
)
async def test_the_guard_refuses_any_request_other_than_the_chat_endpoint(
    method: str, url: str
) -> None:
    inner = answering()
    guard = LoopbackGuard(
        inner, address=LoopbackAddress("127.0.0.1", 11434, CHAT_PATH), method="POST"
    )

    with pytest.raises(ProviderError, match="loopback"):
        await guard.handle_async_request(httpx.Request(method, url))

    assert inner.requests == []


@pytest.mark.asyncio
async def test_the_guard_forwards_the_expected_request_and_closes_the_inner_transport() -> None:
    inner = answering("ok")
    guard = LoopbackGuard(inner, address=LoopbackAddress("::1", 11434, CHAT_PATH), method="POST")

    response = await guard.handle_async_request(
        httpx.Request("POST", "http://[::1]:11434/api/chat", content=b"{}")
    )
    await guard.aclose()

    assert response.status_code == 200 and len(inner.requests) == 1 and inner.closed


# --- Transport réel contre un faux serveur local (aucun Ollama) ---


class LocalServer:
    """Faux serveur HTTP/1.1 sur 127.0.0.1 : répond ``response`` et note chaque requête."""

    def __init__(self, response: bytes) -> None:
        self.response = response
        self.requests: list[tuple[str, dict[str, str], bytes]] = []
        self.connections = 0
        self.port = 0
        self._server: asyncio.Server | None = None

    async def __aenter__(self) -> "LocalServer":
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = int(self._server.sockets[0].getsockname()[1])
        FAKE_AI_PORTS.add(self.port)
        return self

    async def __aexit__(self, *args: object) -> None:
        assert self._server is not None
        self._server.close()
        await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            headers = {
                key.lower(): value
                for key, _, value in (line.partition(": ") for line in lines[1:-2])
            }
            body = await reader.readexactly(int(headers.get("content-length", "0")))
            self.requests.append((lines[0], headers, body))
            writer.write(self.response)
            await writer.drain()
        finally:
            writer.close()


def http_response(status_line: str, body: bytes, *headers: str) -> bytes:
    lines = [
        f"HTTP/1.1 {status_line}",
        f"Content-Length: {len(body)}",
        "Connection: close",
        *headers,
    ]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body


JSON_OK = http_response(
    "200 OK",
    json.dumps(envelope("bonjour")).encode(),
    "Content-Type: application/json; charset=utf-8",
)


@pytest.mark.asyncio
async def test_the_real_transport_reaches_only_the_local_server_and_ignores_proxy_variables(
    monkeypatch,
) -> None:
    async with LocalServer(http_response("502 Bad Gateway", b"proxy")) as proxy:
        async with LocalServer(JSON_OK) as server:
            for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
                monkeypatch.setenv(name, f"http://127.0.0.1:{proxy.port}")
            monkeypatch.delenv("NO_PROXY", raising=False)
            monkeypatch.delenv("no_proxy", raising=False)
            provider = OllamaProvider(base_url=f"http://localhost:{server.port}")

            text = await generate(provider)

    assert text == "bonjour"
    assert proxy.connections == 0
    request_line, headers, body = server.requests[0]
    assert request_line == "POST /api/chat HTTP/1.1"
    assert headers["host"] == f"127.0.0.1:{server.port}"
    assert headers["accept-encoding"] == "identity"
    assert json.loads(body)["model"] == DEFAULT_MODEL
    assert len(server.requests) == 1


@pytest.mark.asyncio
async def test_the_real_transport_makes_no_dns_lookup(monkeypatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("résolution DNS interdite")

    async with LocalServer(JSON_OK) as server:
        monkeypatch.setattr(socket, "getaddrinfo", forbidden)
        monkeypatch.setattr(asyncio.get_running_loop().__class__, "getaddrinfo", forbidden)

        text = await generate(OllamaProvider(base_url=f"http://127.0.0.1:{server.port}"))

    assert text == "bonjour"


@pytest.mark.asyncio
async def test_a_real_redirect_towards_a_second_local_server_is_never_followed() -> None:
    async with LocalServer(JSON_OK) as second:
        redirect = http_response(
            "307 Temporary Redirect", b"", f"Location: http://127.0.0.1:{second.port}/api/chat"
        )
        async with LocalServer(redirect) as first:
            with pytest.raises(ProviderError, match="Redirect refused"):
                await generate(OllamaProvider(base_url=f"http://127.0.0.1:{first.port}"))

    assert len(first.requests) == 1
    assert second.connections == 0


@pytest.mark.asyncio
async def test_a_real_closed_port_is_reported_as_unreachable() -> None:
    async with LocalServer(JSON_OK) as server:
        port = server.port
    # le serveur est fermé : plus rien n'écoute sur ce port

    with pytest.raises(ProviderError, match="unreachable"):
        await generate(OllamaProvider(base_url=f"http://127.0.0.1:{port}"))


# --- Isolation statique ---

SOURCE = Path(ollama_module.__file__)
SHARED = Path(exchange_module.__file__)
LOOPBACK = Path(loopback_module.__file__)
ALLOWED_EXTERNAL = {
    "abc",
    "collections",
    "ssl",
    "asyncio",
    "dataclasses",
    "httpx",
    "ipaddress",
    "json",
    "math",
    "re",
    "typing",
}


def imported(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


def test_the_provider_imports_only_httpx_and_the_standard_helpers_it_needs() -> None:
    modules = imported(SOURCE) | imported(SHARED) | imported(LOOPBACK)

    external = {name.split(".")[0] for name in modules if not name.startswith("patchwork")}
    assert external <= ALLOWED_EXTERNAL
    internal = {name for name in modules if name.startswith("patchwork")}
    assert internal == {
        "patchwork.ai.exchange",
        "patchwork.ai.loopback",
        "patchwork.ai.programs",
        "patchwork.ai.provider",
        "patchwork.ai.types",
    }


def test_the_provider_only_knows_the_chat_endpoint_and_never_pulls_a_model() -> None:
    text = SOURCE.read_text(encoding="utf-8")
    code = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    ).replace(text.split('"""')[1], "")  # hors docstring de module et commentaires

    assert CHAT_PATH == "/api/chat"
    assert code.count("/api/") == 1
    for endpoint in ("pull", "create", "push", "delete", "copy", "generate", "show", "tags"):
        assert f"/api/{endpoint}" not in code
    shared = SHARED.read_text(encoding="utf-8") + LOOPBACK.read_text(encoding="utf-8")
    assert "follow_redirects=False" in shared and "trust_env=True" not in shared
    assert "/api/" not in shared
