"""Connector of the online services, on fake ones: requests, refusals, waits, certificate."""

import datetime as dt
import json
import re
import ssl
from email.utils import format_datetime
from pathlib import Path

import httpcore
import httpx
import pytest
import trustme
from pydantic import SecretStr

from patchwork.ai import online
from patchwork.ai.exchange import MAX_OUTPUT_TOKENS, OUTPUT_SCHEMA, is_model_name, looks_like_key
from patchwork.ai.online import OnlineProvider, list_online_models, parse_online_address
from patchwork.ai.programs import SERVICES
from patchwork.ai.types import Prompt, ProviderConfigError, ProviderError, ProviderProblem
from patchwork.ai.validate import MAX_RAW_BYTES
from tests.fakes import FakeAIServer
from tests.unit.online_fakes import (
    FAKE_KEYS,
    HOSTS,
    MODEL,
    OTHER_URL,
    PATHS,
    FakeService,
    service,
    waits,
)
from tests.unit.test_ai_connectors import envelope

__all__ = ["service", "waits"]  # fixtures

REAL_TRANSPORT = online.open_transport  # conftest.py replaces it during each test
PROMPT = Prompt("the rules", "the text")
OK = (200, envelope("text"), {})
SECRET = "S3cr3t-server-text"


def provider(name: str = "groq", *, on_wait=None) -> OnlineProvider:
    chosen = SERVICES[name]
    return OnlineProvider(
        chosen,
        address=parse_online_address(chosen.default_url or OTHER_URL),
        key=SecretStr(FAKE_KEYS[name]),
        model=MODEL,
        on_wait=on_wait,
    )


async def generate(ai: OnlineProvider, *, seconds: float = 5) -> str:
    return await ai.generate(PROMPT, max_output_bytes=MAX_RAW_BYTES, timeout_seconds=seconds)


async def failure(ai: OnlineProvider, *, seconds: float = 5) -> ProviderError:
    with pytest.raises(ProviderError) as caught:
        await generate(ai, seconds=seconds)
    assert SECRET not in str(caught.value) and ai._key.get_secret_value() not in repr(caught.value)
    return caught.value


# --- What is sent ---


@pytest.mark.asyncio
@pytest.mark.parametrize("name", [name for name in SERVICES if name != "anthropic"])
async def test_the_exact_request_of_each_service(service: FakeService, name) -> None:
    service.will(OK)
    own = {
        "groq": {"max_completion_tokens": MAX_OUTPUT_TOKENS, "reasoning_effort": "low"},
        "mistral": {"max_tokens": MAX_OUTPUT_TOKENS, "reasoning_effort": "none"},
        "other-online": {"max_tokens": MAX_OUTPUT_TOKENS, "reasoning_effort": "none"},
        "openai": {
            "max_completion_tokens": MAX_OUTPUT_TOKENS,
            "reasoning_effort": "none",
            "store": False,
        },
    }.get(name, {"max_completion_tokens": MAX_OUTPUT_TOKENS, "reasoning_effort": "none"})

    assert await generate(provider(name)) == "text"

    (request,) = service.requests
    path = f"{PATHS.get(name, '/v1')}/chat/completions"
    assert (request.method, str(request.url)) == ("POST", f"https://{HOSTS[name]}{path}")
    assert request.headers["authorization"] == f"Bearer {FAKE_KEYS[name]}"
    sent = str(request.headers.raw) + request.content.decode()
    assert not [key for other, key in FAKE_KEYS.items() if other != name and key in sent]
    assert FAKE_KEYS[name] not in request.content.decode() + str(request.url)
    assert service.bodies == [
        {
            "model": MODEL,
            "messages": [
                {"role": "system", "content": "the rules"},
                {"role": "user", "content": "the text"},
            ],
            "stream": False,
            "temperature": 0,
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "remediation", "strict": True, "schema": OUTPUT_SCHEMA},
            },
            **own,
        }
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("name", SERVICES)
async def test_the_list_of_the_models(service: FakeService, name) -> None:
    key = FAKE_KEYS[name]
    big = {"id": "a", "text": "x" * 3_000_000}
    service.will((200, {"data": [big, {"id": "b"}, {"id": f"x{key}"}]}, {}))
    chosen = SERVICES[name]
    address = parse_online_address(chosen.default_url or OTHER_URL)

    names = await list_online_models(chosen, address, SecretStr(key), timeout_seconds=5)

    assert names == ("a", "b")
    assert service.lines == [f"GET https://{HOSTS[name]}{PATHS.get(name, '/v1')}/models"]
    assert service.requests[0].headers["authorization"] == f"Bearer {key}"


@pytest.mark.asyncio
async def test_a_list_that_is_too_large(service: FakeService) -> None:
    service.will((200, b" " * (online.MAX_LIST_BYTES + 1), {}))
    chosen = SERVICES["openrouter"]

    with pytest.raises(ProviderError, match="too large"):
        await list_online_models(
            chosen,
            parse_online_address(chosen.default_url),
            SecretStr(FAKE_KEYS["openrouter"]),
            timeout_seconds=5,
        )


def test_the_key_is_not_in_the_representations() -> None:
    ai = provider()

    for item in (ai, ai._chat, ai._key, vars(ai), vars(ai._chat)):
        assert FAKE_KEYS["groq"] not in repr(item)


# --- The address ---


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("https://ai.example.com/v1", "https://ai.example.com/v1"),
        ("https://AI.Example.com/v1/", "https://ai.example.com/v1"),
        ("https://ai.example.com", "https://ai.example.com/v1"),
        ("https://ai.example.com:8443/a/b", "https://ai.example.com:8443/a/b"),
        ("https://ai.example.com/1/2/3/4/5/6/7/8", "https://ai.example.com/1/2/3/4/5/6/7/8"),
    ],
)
def test_an_accepted_address(text, expected) -> None:
    assert str(parse_online_address(text)) == expected


@pytest.mark.parametrize(
    "text",
    [
        "http://ai.example.com/v1",
        "ai.example.com/v1",
        "https://127.0.0.1/v1",
        "https://127.1/v1",
        "https://[::1]/v1",
        "https://localhost/v1",
        "https://ai.example.com./v1",
        "https://user:pw@ai.example.com/v1",
        "https://ai.example.com/v1?a=b",
        "https://ai.example.com/v1?",
        "https://ai.example.com/v1#a",
        "https://ai.example.com/a//b",
        "https://ai.example.com/a%2fb",
        "https://ai.example.com/1/2/3/4/5/6/7/8/9",
        "https://ai.example.com:0/v1",
        "https://ai.example.com:99999/v1",
        "https://\u00e9.example.com/v1",
        "https://ai.example.com/v1\n",
        "",
        None,
    ],
)
def test_a_refused_address(text) -> None:
    with pytest.raises(ProviderConfigError) as caught:
        parse_online_address(text)

    assert str(caught.value).startswith("The URL must be https://")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "http://api.groq.com/openai/v1/chat/completions",
        "https://api.groq.com:444/openai/v1/chat/completions",
        "https://api.openai.com/openai/v1/chat/completions",
        "https://api.groq.com/openai/v1/models",
        "https://api.groq.com/openai/v1/chat/completions?a=b",
    ],
)
async def test_the_last_check_refuses_any_other_request(service: FakeService, url) -> None:
    from patchwork.ai.exchange import RequestGuard

    guard = RequestGuard(
        service,
        scheme="https",
        host="api.groq.com",
        port=443,
        path="/openai/v1/chat/completions",
        method="POST",
        refusal="refused",
    )

    with pytest.raises(ProviderError, match="refused"):
        await guard.handle_async_request(httpx.Request("POST", url))
    assert service.requests == []


# --- The second form ---


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 422])
async def test_a_second_try_without_the_optional_fields_then_the_same_form(
    service: FakeService, status
) -> None:
    service.will((status, {"error": SECRET}, {}), OK)
    ai = provider("openai")

    assert [await generate(ai) for _ in range(3)] == ["text"] * 3

    first, *others = service.bodies
    assert first.pop("temperature") == 0 and first.pop("reasoning_effort") == "none"
    assert others == [first] * 3 and first["store"] is False


@pytest.mark.asyncio
async def test_there_is_one_second_try_when_both_forms_are_refused(service: FakeService) -> None:
    service.will((400, {}, {}))
    ai = provider()

    for _ in range(2):
        assert (await failure(ai)).status == 400

    assert ["temperature" in body for body in service.bodies] == [True, False, True]


@pytest.mark.asyncio
async def test_the_second_form_is_kept_after_a_wait(service: FakeService, waits) -> None:
    service.will((400, {}, {}), (429, {}, {"Retry-After": "2"}), OK)

    assert await generate(provider(on_wait=lambda message: None)) == "text"

    assert ["temperature" in body for body in service.bodies] == [True, False, False]
    assert waits == [2.0]


# --- The answer ---


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("body", "message"),
    [
        ({"error": {"message": SECRET}}, "Groq answered with an error."),
        ({**envelope("text"), "error": SECRET}, "Groq answered with an error."),
        (envelope("text", error={"code": 502}), "Groq answered with an error."),
        (envelope("text", finish_reason="error"), "Groq stopped before the end of its answer."),
        (envelope("text", finish_reason="content_filter"), "Groq stopped before the end"),
        (envelope("text", finish_reason="tool_calls"), "Groq stopped before the end"),
        (envelope("text", finish_reason=["stop"]), "Groq stopped before the end"),
        (envelope("text", finish_reason={"stop": 1}), "Groq stopped before the end"),
        (envelope("text", finish_reason=1), "Groq stopped before the end"),
        (envelope("text", finish_reason=True), "Groq stopped before the end"),
        (b"[" * 40_000, "invalid response"),
        (envelope(None), "invalid response"),
        ({"choices": []}, "invalid response"),
        ({"choices": [SECRET]}, "invalid response"),
        ([SECRET], "invalid response"),
    ],
)
async def test_an_answer_that_is_not_accepted(service: FakeService, body, message) -> None:
    service.will((200, body, {}))

    error = await failure(provider())

    assert message.lower() in str(error).lower()


@pytest.mark.asyncio
async def test_a_truncated_answer(service: FakeService) -> None:
    service.will((200, envelope("text", finish_reason="length"), {}))

    assert (await failure(provider())).problem is ProviderProblem.CUT


@pytest.mark.asyncio
async def test_an_absent_reason_is_accepted(service: FakeService) -> None:
    body = envelope("text")
    del body["choices"][0]["finish_reason"]  # type: ignore[index]
    service.will((200, body, {}))

    assert await generate(provider()) == "text"


@pytest.mark.asyncio
@pytest.mark.parametrize("escaped", [False, True])
async def test_an_answer_that_repeats_the_key_is_refused(service: FakeService, escaped) -> None:
    key = FAKE_KEYS["groq"]
    text = json.dumps({"summary": key})
    if escaped:
        text = text.replace("g", "\\u0067")
    service.will((200, envelope(text), {}))

    assert "repeated the key" in str(await failure(provider()))


# --- Refusals ---


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "final", "message"),
    [
        (401, True, "Groq refused the key (401)."),
        (402, True, "Groq says that your account has no credit left (402)."),
        (403, True, "Groq does not accept this account or this country (403)."),
        (404, False, "Groq does not know this model (404)."),
        (429, True, "a limit is reached, or that your account has no credit left (429)."),
        (500, False, "Groq answered HTTP 500."),
        (503, False, "Groq is not available now (503)."),
        (529, False, "Groq is not available now (529)."),
    ],
)
async def test_the_refusals(service: FakeService, waits, status, final, message) -> None:
    service.will((status, {"error": f"{SECRET} {FAKE_KEYS['groq']}"}, {}))

    error = await failure(provider(on_wait=lambda text: None))

    assert str(error).endswith(message) and (error.status, error.final) == (status, final)
    assert len(service.requests) == 1 and waits == []


@pytest.mark.asyncio
async def test_a_404_of_openrouter_names_the_privacy_settings(service: FakeService) -> None:
    service.will((404, {}, {}))

    assert "https://openrouter.ai/settings/privacy" in str(await failure(provider("openrouter")))


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["https://evil.example/", "http://api.groq.com/", "/other"])
async def test_a_redirect_is_refused(service: FakeService, target) -> None:
    service.will((307, {}, {"Location": target}))

    assert "Redirect refused" in str(await failure(provider()))
    assert [request.url.host for request in service.requests] == ["api.groq.com"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("raised", "problem"),
    [
        (httpx.ConnectError(SECRET), ProviderProblem.UNREACHABLE),
        (httpx.ReadTimeout(SECRET), ProviderProblem.LATE),
    ],
)
async def test_the_errors_of_the_connection(service: FakeService, raised, problem) -> None:
    service.will(raised)

    assert (await failure(provider())).problem is problem


# --- Waits ---


def date_in(seconds: float) -> str:
    return format_datetime(dt.datetime.now(dt.UTC) + dt.timedelta(seconds=seconds), usegmt=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [429, 503, 529])
@pytest.mark.parametrize("asked", ["7", "60", "date"])
async def test_a_short_wait_then_one_new_try(service: FakeService, waits, status, asked) -> None:
    messages: list[str] = []
    service.will((status, {}, {"Retry-After": date_in(30) if asked == "date" else asked}), OK)

    assert await generate(provider(on_wait=messages.append)) == "text"

    (waited,) = waits
    assert 25 < waited <= 30 if asked == "date" else waited == float(asked)
    assert len(service.requests) == 2 and len(messages) == 1
    assert messages[0].startswith("Groq asks to wait: next try in ")


@pytest.mark.asyncio
async def test_there_is_only_one_new_try(service: FakeService, waits) -> None:
    service.will((429, {}, {"Retry-After": "5"}))

    error = await failure(provider(on_wait=lambda text: None))

    assert not error.final and len(service.requests) == 2 and waits == [5.0]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [429, 503])
@pytest.mark.parametrize("asked", ["61", "9" * 400, "date"])
async def test_a_wait_that_is_too_long(service: FakeService, waits, status, asked) -> None:
    service.will((status, {}, {"Retry-After": date_in(200_000) if asked == "date" else asked}))

    error = await failure(provider(on_wait=lambda text: None))

    assert error.final and len(service.requests) == 1 and waits == []
    assert ("61 second(s)" if asked == "61" else "more than a day") in str(error)


@pytest.mark.asyncio
async def test_the_total_of_the_waits_is_limited(service: FakeService, waits) -> None:
    limited = (429, {}, {"Retry-After": "60"})
    service.will(*[limited, OK] * 5, limited)
    ai = provider(on_wait=lambda text: None)

    for _ in range(5):
        assert await generate(ai) == "text"
    error = await failure(ai)

    assert waits == [60.0] * 5 and error.final and len(service.requests) == 11
    assert "the limit of 5 minutes for a scan is reached" in str(error)


@pytest.mark.asyncio
async def test_the_wait_is_not_in_the_time_of_the_call(
    service: FakeService, waits, monkeypatch
) -> None:
    given: list[float] = []
    real = online.exchange

    async def noted(guard, **options):
        given.append(options["timeout_seconds"])
        return await real(guard, **options)

    monkeypatch.setattr(online, "exchange", noted)
    service.will((429, {}, {"Retry-After": "50"}), OK)

    await generate(provider(on_wait=lambda text: None), seconds=10)

    assert given[0] == 10 and 9 < given[1] <= 10


@pytest.mark.asyncio
async def test_no_new_try_when_no_time_is_left(service: FakeService, waits, monkeypatch) -> None:
    moments = iter([0.0, 100.0])
    monkeypatch.setattr(online, "perf_counter", lambda: next(moments))
    service.will((429, {}, {"Retry-After": "5"}))

    error = await failure(provider(on_wait=lambda text: None))

    assert error.problem is ProviderProblem.LATE and waits == []


@pytest.mark.asyncio
async def test_without_a_display_there_is_no_wait(service: FakeService, waits) -> None:
    service.will((429, {}, {"Retry-After": "5"}))

    assert "asks to wait for 5 second(s) (429)" in str(await failure(provider()))
    assert waits == [] and len(service.requests) == 1


# --- The certificate, on a real connection to this computer ---


class ToThisComputer(httpcore.AsyncNetworkBackend):
    """Connects to the fake server, whatever the name is: no DNS query."""

    def __init__(self, port: int) -> None:
        self._port = port
        self._real = httpcore.AnyIOBackend()

    async def connect_tcp(self, host, port, **options):
        return await self._real.connect_tcp("127.0.0.1", self._port, **options)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("certified", "known", "accepted"),
    [
        ("api.groq.com", True, True),
        ("api.groq.com", False, False),
        ("evil.example", True, False),
    ],
)
async def test_the_certificate_and_the_name_are_checked(
    monkeypatch, certified, known, accepted
) -> None:
    authority = trustme.CA()
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    authority.issue_cert(certified).configure_cert(server_context)
    client_context = httpx.create_ssl_context(trust_env=False)
    if known:
        authority.configure_trust(client_context)
        monkeypatch.setattr(online, "tls_context", lambda: client_context)

    with FakeAIServer(OK) as server:
        server._server.socket = server_context.wrap_socket(server._server.socket, server_side=True)

        def opened() -> httpx.AsyncBaseTransport:
            transport = REAL_TRANSPORT()
            transport._pool._network_backend = ToThisComputer(server.port)  # type: ignore
            return transport

        monkeypatch.setattr(online, "open_transport", opened)
        if accepted:
            assert await generate(provider()) == "text"
        else:
            assert (await failure(provider())).problem is ProviderProblem.UNREACHABLE

    assert len(server.requests) == (1 if accepted else 0)


def test_the_real_context_checks_everything(monkeypatch) -> None:
    monkeypatch.setenv("SSL_CERT_FILE", "missing-file")  # it is ignored
    online.tls_context.cache_clear()

    context = online.tls_context()

    assert context.verify_mode is ssl.CERT_REQUIRED and context.check_hostname
    assert context.cert_store_stats()["x509_ca"] > 50


def test_only_one_module_can_go_online() -> None:
    folder = Path(online.__file__).parent
    texts = {path.name: path.read_text(encoding="utf-8") for path in folder.glob("*.py")}

    assert [name for name, text in texts.items() if "Authorization" in text] == ["online.py"]
    opened = {name: re.findall(r"HTTPTransport\(", text) for name, text in texts.items()}
    assert sorted(name for name, found in opened.items() if found) == ["loopback.py", "online.py"]
    assert "verify=False" not in "".join(texts.values())


# --- A key in the place of a model ---


@pytest.mark.parametrize("key", [*list(FAKE_KEYS.values())[:-1], "hf_" + "a" * 5, "AIza" + "b"])
def test_a_key_is_not_a_model(key) -> None:
    for text in (key, f"@{key}", f"~{key}", f"model@{key}", f"{key}~model"):
        assert looks_like_key(text) and not is_model_name(text)


@pytest.mark.parametrize(
    "name",
    [
        "openai/gpt-oss-120b",
        "qwen3.5:4b-q4_K_M",
        "mistral-small-latest",
        "deepseek/r1:free",
        "a",
        "qwen3-4b@q4_k_m",
        "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
        "~google/gemini-flash-latest",
    ],
)
def test_a_model_is_not_a_key(name) -> None:
    assert is_model_name(name) and not looks_like_key(name)


def test_a_very_short_key_is_not_searched_in_the_answers() -> None:
    assert not online._repeats('{"summary": "abc"}', "abc")
