"""The connectors of the six local programs: same protections, on a fake server of this computer.

No real AI is ever called: conftest.py refuses any port that is not the one of a fake server.
"""

import asyncio
import json
import re
from pathlib import Path

import httpx
import pytest

import patchwork.ai.openai_format as module
from patchwork.adapt import make_provider
from patchwork.ai import loopback
from patchwork.ai.exchange import ENVELOPE_ALLOWANCE, MAX_OUTPUT_TOKENS, OUTPUT_SCHEMA
from patchwork.ai.loopback import (
    LoopbackAddress,
    LoopbackEndpoint,
    is_online_model,
    parse_address,
)
from patchwork.ai.openai_format import MAX_LIST_BYTES, OpenAIFormatProvider, list_models
from patchwork.ai.programs import OLLAMA, PROGRAMS
from patchwork.ai.types import ProviderConfigError, ProviderError, ProviderProblem
from tests.fakes import FakeAIServer, stopped_ai_server
from tests.unit.test_ai_ollama import (
    PROMPT,
    SECRET,
    Dripping,
    FakeTransport,
    Flood,
    generate,
    imported,
    serving,
)
from tests.unit.test_ai_ollama import envelope as ollama_envelope

LMSTUDIO = PROGRAMS["lmstudio"]
OTHERS = [program for program in PROGRAMS.values() if program is not OLLAMA]
MODEL = "library/model:1b"


def envelope(content: object = "ok", **choice: object) -> dict[str, object]:
    message = {"role": "assistant", "content": content}
    return {
        "id": "x",
        "object": "chat.completion",
        "choices": [{"index": 0, "message": message, "finish_reason": "stop", **choice}],
        "usage": {"total_tokens": 1},
    }


def answer(program, content: object = "ok", *, truncated: bool = False) -> dict[str, object]:
    reason = "length" if truncated else "stop"
    if program is OLLAMA:
        return ollama_envelope(content, done_reason=reason)
    return envelope(content, finish_reason=reason)


def on(transport: FakeTransport) -> OpenAIFormatProvider:
    return OpenAIFormatProvider(
        LMSTUDIO, base_url="http://127.0.0.1:1234/v1", model=MODEL, transport=transport
    )


async def failure(transport: FakeTransport, **options: object) -> ProviderError:
    with pytest.raises(ProviderError) as caught:
        await generate(on(transport), **options)
    assert SECRET not in str(caught.value)
    return caught.value


# --- A fake server, for the six programs ---


@pytest.fixture(params=PROGRAMS.values(), ids=PROGRAMS)
def program(request):
    return request.param


async def ask(program, *answers, delay: float = 0, **options) -> tuple[object, FakeAIServer]:
    """The text or the error, and the server with the requests that it received."""
    with FakeAIServer(*answers, delay=delay) as server:
        provider = make_provider(MODEL, program, server.url)
        try:
            result: object = await generate(provider, **options)
        except ProviderError as error:
            assert SECRET not in str(error) and program.label in str(error) + program.label
            result = error
    return result, server


@pytest.mark.asyncio
async def test_a_good_answer(program) -> None:
    result, server = await ask(program, (200, answer(program, "text"), {}))

    path = "/api/chat" if program is OLLAMA else f"{program.path}/chat/completions"
    _, _, headers, body = server.requests[0]
    assert result == "text" and server.lines == [f"POST {path}"]
    assert json.loads(body)["model"] == MODEL
    assert headers["accept-encoding"] == "identity"
    assert not {"authorization", "cookie"} & set(headers)


@pytest.mark.asyncio
async def test_an_answer_that_was_cut(program) -> None:
    result, _ = await ask(program, (200, answer(program, "{", truncated=True), {}))

    assert str(result) == f"The {program.label} response was truncated (length limit)."


@pytest.mark.asyncio
async def test_an_answer_that_is_too_long(program) -> None:
    long_text, _ = await ask(program, (200, answer(program, "x" * 101), {}), max_output_bytes=100)
    long_body, _ = await ask(program, (200, b" " * 100_000, {}), max_output_bytes=100)

    assert str(long_text) == f"The {program.label} response exceeds the allowed size."
    assert str(long_body) == f"The {program.label} response is too large."


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
async def test_a_redirect_is_never_followed(program, status) -> None:
    with FakeAIServer((200, answer(program), {})) as second:
        headers = {"Location": f"{second.url}/{SECRET}"}
        result, server = await ask(program, (status, b"", headers))

    assert str(result) == "Redirect refused: it is never followed."
    assert len(server.requests) == 1 and second.requests == []


@pytest.mark.asyncio
async def test_a_slow_answer(program) -> None:
    result, _ = await ask(program, (200, answer(program), {}), delay=0.5, timeout_seconds=0.1)

    assert str(result) == f"{program.label} did not answer within the time limit."
    assert result.problem is ProviderProblem.LATE


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [b"", b"no", b"[]", b"{}", b"[" * 5_000, b'{"a": 1, "a": 2}'])
async def test_a_malformed_answer(program, body) -> None:
    result, _ = await ask(program, (200, body, {}))

    assert str(result) == f"{program.label} returned an invalid response."


@pytest.mark.asyncio
async def test_a_refused_request(program) -> None:
    result, server = await ask(program, (400, {"error": SECRET}, {}))

    assert str(result) == f"{program.label} answered HTTP 400." and result.status == 400
    assert len(server.requests) == (1 if program is OLLAMA else 2)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403])
async def test_a_server_that_asks_for_a_key(program, status) -> None:
    result, server = await ask(program, (status, {"error": SECRET}, {}))

    assert "it asks for a key" in str(result) and result.problem is ProviderProblem.KEY
    assert len(server.requests) == 1


@pytest.mark.asyncio
async def test_an_unknown_model(program) -> None:
    result, server = await ask(program, (404, {"error": SECRET}, {}))

    assert "(404)" in str(result) and result.status == 404 and len(server.requests) == 1


@pytest.mark.asyncio
async def test_a_stopped_server(program) -> None:
    with (
        stopped_ai_server() as url,
        pytest.raises(ProviderError, match="is unreachable on the loopback") as caught,
    ):
        await generate(make_provider(MODEL, program, url))

    assert caught.value.problem is ProviderProblem.UNREACHABLE


@pytest.mark.asyncio
async def test_no_test_can_call_a_real_ai(program) -> None:
    with pytest.raises(AssertionError, match="no test may call a real AI"):
        await generate(make_provider(MODEL, program, program.default_url or "http://127.0.0.1"))


@pytest.mark.asyncio
async def test_the_proxy_variables_are_ignored(program, monkeypatch) -> None:
    with FakeAIServer((502, b"proxy", {})) as proxy:
        for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
            monkeypatch.setenv(name, proxy.url)
        for name in ("NO_PROXY", "no_proxy"):
            monkeypatch.delenv(name, raising=False)
        result, _ = await ask(program, (200, answer(program, "text"), {}))

    assert result == "text" and proxy.requests == []


# --- Address ---


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://127.0.0.1", ("127.0.0.1", 1234, "/v1")),
        ("http://127.0.0.1/", ("127.0.0.1", 1234, "/v1")),
        ("http://127.0.0.1:8080", ("127.0.0.1", 8080, "/v1")),
        ("http://127.0.0.1:80", ("127.0.0.1", 80, "/v1")),
        ("http://127.0.0.1:80/v1", ("127.0.0.1", 80, "/v1")),
        ("HTTP://LocalHost:8080/v1/", ("127.0.0.1", 8080, "/v1")),
        ("http://[::1]:8080/engines/llama.cpp/v1", ("::1", 8080, "/engines/llama.cpp/v1")),
    ],
)
def test_the_accepted_addresses(url, expected) -> None:
    assert parse_address(url, LMSTUDIO) == LoopbackAddress(*expected)


NOT_THIS_COMPUTER = [
    "http://192.168.1.10:1234/v1",
    "http://example.com/v1",
    "https://127.0.0.1:1234/v1",
    "http://0.0.0.0:1234/v1",
    "http://[::]:1234/v1",
    "http://[::ffff:127.0.0.1]/v1",
    "http://169.254.169.254/v1",
    "http://127.1/v1",
    "http://localhost.example.com/v1",
    "127.0.0.1:1234",
]


@pytest.mark.parametrize(
    "url",
    [
        *NOT_THIS_COMPUTER,
        "http://user:pw@127.0.0.1/v1",
        "http://127.0.0.1@example.com/v1",
        "http://127.0.0.1/v1?key=x",
        "http://127.0.0.1/v1?",
        "http://127.0.0.1/v1#x",
        "http://127.0.0.1/v1//x",
        "http://127.0.0.1/v1%2Fx",
        "http://127.0.0.1/v 1",
        "http://127.0.0.1/a/b/c/d/e/f",
        "http://127.0.0.1:0/v1",
        "http://127.0.0.1:99999/v1",
        "http://127.0.0.1/é",
        "",
        None,
    ],
)
def test_any_other_address_is_refused(url) -> None:
    for program in OTHERS:
        with pytest.raises(ProviderConfigError, match="loopback address") as caught:
            OpenAIFormatProvider(program, base_url=url, model=MODEL)
        assert not url or url not in str(caught.value)


def test_the_default_addresses() -> None:
    assert {name: program.default_url for name, program in PROGRAMS.items()} == {
        "ollama": "http://127.0.0.1:11434",
        "lmstudio": "http://127.0.0.1:1234/v1",
        "docker": "http://127.0.0.1:12434/engines/v1",
        "llamacpp": "http://127.0.0.1:9931/v1",
        "vllm": "http://127.0.0.1:8000/v1",
        "other": None,
    }
    for program in PROGRAMS.values():
        if program.default_url:
            assert str(parse_address(program.default_url, program)) == program.default_url


@pytest.mark.asyncio
async def test_the_port_80_can_be_used() -> None:
    transport = serving(httpx.Response(200, json=envelope()))
    provider = OpenAIFormatProvider(
        LMSTUDIO, base_url="http://127.0.0.1:80", model=MODEL, transport=transport
    )

    assert await generate(provider) == "ok"
    assert str(transport.requests[0].url) == "http://127.0.0.1/v1/chat/completions"


# --- Models that run on the servers of Ollama ---


@pytest.mark.parametrize(
    ("name", "online"),
    [
        ("gemma4:cloud", True),
        ("gpt-oss:120b-cloud", True),
        ("user/model:Cloud", True),
        ("model:1b", False),
        ("cloud", False),
        ("my-cloud", False),
        ("cloud:1b", False),
        ("model:cloudy", False),
        ("model:mycloud", False),
    ],
)
def test_an_online_model_is_refused_by_every_connector(program, name, online) -> None:
    assert is_online_model(name) is online
    url = program.default_url or "http://127.0.0.1"
    if online:
        with pytest.raises(ValueError, match="runs on the servers of Ollama"):
            make_provider(name, program, url)
    else:
        assert make_provider(name, program, url).name == program.name


# --- The format of OpenAI ---


@pytest.mark.asyncio
async def test_the_body_of_the_request() -> None:
    transport = serving(httpx.Response(200, json=envelope()))

    await generate(on(transport))
    await generate(on(transport), max_output_bytes=100)

    first, second = (json.loads(request.content) for request in transport.requests)
    assert first == {
        "model": MODEL,
        "messages": [
            {"role": "system", "content": PROMPT.system},
            {"role": "user", "content": PROMPT.user},
        ],
        "stream": False,
        "temperature": 0,
        "seed": 0,
        "max_tokens": MAX_OUTPUT_TOKENS,
        "response_format": {
            "type": "json_schema",
            "json_schema": {"name": "remediation", "strict": True, "schema": OUTPUT_SCHEMA},
        },
        "reasoning_effort": "none",
    }
    assert second["max_tokens"] == 100
    transport.requests[0].content.decode("ascii")
    assert transport.closed


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 422])
async def test_one_more_try_without_reasoning_effort(status) -> None:
    refused, accepted = (status, {"error": SECRET}, {}), (200, envelope("text"), {})

    result, server = await ask(LMSTUDIO, refused, accepted)
    twice, second = await ask(LMSTUDIO, refused, refused, accepted)

    first, again = (json.loads(body) for _, _, _, body in server.requests)
    assert result == "text" and first.pop("reasoning_effort") == "none" and first == again
    assert twice.status == status and len(second.requests) == 2


@pytest.mark.asyncio
async def test_the_accepted_form_is_kept_and_there_is_one_second_try() -> None:
    refused, accepted = (400, {}, {}), (200, envelope("text"), {})
    with FakeAIServer(refused, accepted, accepted) as server:
        provider = make_provider(MODEL, LMSTUDIO, server.url)
        assert [await generate(provider), await generate(provider)] == ["text", "text"]
    with FakeAIServer(refused) as hopeless:
        provider = make_provider(MODEL, LMSTUDIO, hopeless.url)
        for _ in range(2):
            with pytest.raises(ProviderError):
                await generate(provider)

    def full(requests) -> list[bool]:
        return ["reasoning_effort" in json.loads(body) for _, _, _, body in requests]

    assert full(server.requests) == [True, False, False]
    assert full(hopeless.requests) == [True, False, True]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [404, 429, 500, 503])
async def test_no_second_try_after_another_code(status) -> None:
    transport = serving(httpx.Response(status, json={"error": SECRET}))

    assert (await failure(transport)).status == status
    assert len(transport.requests) == 1


@pytest.mark.asyncio
async def test_the_two_tries_share_the_time_limit() -> None:
    async def slow(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.3)
        return httpx.Response(400, json={})

    transport = FakeTransport(slow)

    assert (await failure(transport, timeout_seconds=0.45)).problem is ProviderProblem.LATE
    assert len(transport.requests) == 2


@pytest.mark.asyncio
async def test_the_reasoning_is_ignored() -> None:
    document = envelope()
    document["choices"][0]["message"] = {
        "content": "text",
        "reasoning": SECRET,
        "reasoning_content": SECRET,
        "tool_calls": [],
    }

    assert await generate(on(serving(httpx.Response(200, json=document)))) == "text"


@pytest.mark.asyncio
async def test_a_text_that_was_cut_during_the_reasoning_is_said_to_be_cut() -> None:
    transport = serving(httpx.Response(200, json=envelope(None, finish_reason="length")))

    assert "truncated" in str(await failure(transport))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "document",
    [
        {"error": SECRET},
        {"choices": None},
        {"choices": []},
        {"choices": {}},
        {"choices": ["x"]},
        {"choices": [{}]},
        {"choices": [{"message": "x"}]},
        {"choices": [{"message": {}}]},
        envelope(None),
        envelope(["x"]),
        envelope(5),
        envelope("half a character: \ud800"),
    ],
)
async def test_an_invalid_envelope(document) -> None:
    body = json.dumps(document).encode()
    response = httpx.Response(200, content=body, headers={"Content-Type": "application/json"})

    assert str(await failure(serving(response))) == "LM Studio returned an invalid response."


@pytest.mark.asyncio
async def test_a_body_that_never_ends() -> None:
    headers = {"Content-Type": "application/json"}
    flood = Flood()

    dripping = httpx.Response(200, headers=headers, stream=Dripping())
    late = await failure(serving(dripping), timeout_seconds=0.05)
    large = await failure(
        serving(httpx.Response(200, headers=headers, stream=flood)), max_output_bytes=100
    )

    assert late.problem is ProviderProblem.LATE and "too large" in str(large)
    assert flood.sent <= 6 * 100 + ENVELOPE_ALLOWANCE + 1_000


@pytest.mark.asyncio
async def test_an_answer_that_is_not_json() -> None:
    response = httpx.Response(200, content=b"{}", headers={"Content-Type": "text/html"})

    assert "content type" in str(await failure(serving(response)))


@pytest.mark.parametrize("model", ["", "a b", "-x", "a@é", "x" * 101, "é", None])
def test_a_model_name_that_the_report_refuses(model) -> None:
    with pytest.raises(ProviderConfigError, match="Invalid LM Studio model name"):
        OpenAIFormatProvider(LMSTUDIO, base_url="http://127.0.0.1", model=model)


@pytest.mark.asyncio
@pytest.mark.parametrize("limits", [{"max_output_bytes": 0}, {"timeout_seconds": float("nan")}])
async def test_invalid_limits_send_nothing(limits) -> None:
    transport = serving(httpx.Response(200, json=envelope()))

    with pytest.raises(ProviderConfigError):
        await generate(on(transport), **limits)

    assert transport.requests == []


# --- The names of the models ---

ADDRESS = LoopbackAddress("127.0.0.1", 1234, "/v1")


async def names(response: httpx.Response) -> tuple[tuple[str, ...], FakeTransport]:
    transport = serving(response)
    found = await list_models(ADDRESS, label="LM Studio", timeout_seconds=1, transport=transport)
    return found, transport


@pytest.mark.asyncio
async def test_the_names_of_the_models() -> None:
    entries = [{"id": "b"}, {"id": "a"}, {"id": "b"}, {"id": 5}, {}, "x"]

    found, transport = await names(httpx.Response(200, json={"data": entries}))

    request = transport.requests[0]
    assert found == ("b", "a")
    assert (request.method, str(request.url)) == ("GET", "http://127.0.0.1:1234/v1/models")
    assert request.content == b"" and "content-type" not in request.headers


@pytest.mark.asyncio
async def test_a_server_without_a_model() -> None:
    assert (await names(httpx.Response(200, json={"data": None})))[0] == ()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, json={"data": "x"}),
        httpx.Response(200, json=[]),
        httpx.Response(200, json={"data": ["x" * MAX_LIST_BYTES]}),
        httpx.Response(307, headers={"Location": "http://127.0.0.1:1/"}),
        httpx.Response(500),
    ],
    ids=["data", "list", "large", "redirect", "error"],
)
async def test_an_unusable_list(response) -> None:
    with pytest.raises(ProviderError):
        await names(response)


# --- Closed list of the requests ---


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "url"),
    [
        ("GET", "http://127.0.0.1:1234/v1/chat/completions"),
        ("POST", "http://127.0.0.1:1234/v1/models"),
        ("POST", "http://127.0.0.1:1234/chat/completions"),
        ("POST", "http://127.0.0.1:1235/v1/chat/completions"),
        ("POST", "http://127.0.0.1/v1/chat/completions"),
        ("POST", "http://127.0.0.2:1234/v1/chat/completions"),
        ("POST", "https://127.0.0.1:1234/v1/chat/completions"),
        ("POST", "http://127.0.0.1:1234/v1/chat/completions?x=1"),
        ("POST", "http://example.com:1234/v1/chat/completions"),
    ],
)
async def test_the_guard_only_lets_the_expected_request_through(method, url) -> None:
    transport = serving(httpx.Response(200, json=envelope()))
    address = LoopbackAddress("127.0.0.1", 1234, "/v1/chat/completions")
    guard = loopback.LoopbackGuard(transport, address=address, method="POST")

    with pytest.raises(ProviderError, match="only contacts the loopback"):
        await guard.handle_async_request(httpx.Request(method, url))

    assert transport.requests == []


def test_the_module_only_knows_two_requests() -> None:
    source = Path(module.__file__).read_text(encoding="utf-8")
    code = source.replace(source.split('"""')[1], "")

    assert re.findall(r'_PATH = "([^"]+)"', code) == ["/chat/completions", "/models"]
    assert code.count("LoopbackEndpoint(") == 1 and '"GET", MODELS_PATH' in code
    assert "AsyncClient" not in code and "http://" not in code


def test_only_the_check_asks_for_the_names_of_the_models() -> None:
    package = Path(module.__file__).parent.parent
    users = [
        path.relative_to(package).as_posix()
        for path in sorted(package.rglob("*.py"))
        if re.search(r"list_(online_)?models\(", path.read_text(encoding="utf-8"))
    ]

    assert users == ["ai/online.py", "ai/openai_format.py", "check_ai.py"]


def test_only_two_modules_open_connections() -> None:
    folder = Path(module.__file__).parent
    clients = [
        path.name
        for path in sorted(folder.glob("*.py"))
        if re.search(
            r"httpx\.(AsyncClient|Client|AsyncHTTP|HTTP|get|post)", path.read_text("utf-8")
        )
    ]

    assert clients == ["exchange.py", "loopback.py", "online.py"]  # the first one opens nothing
    assert "HTTPTransport(" not in (folder / "exchange.py").read_text(encoding="utf-8")
    assert "patchwork.ai.loopback" in imported(Path(module.__file__))
    assert LoopbackEndpoint.__module__ == "patchwork.ai.loopback"
