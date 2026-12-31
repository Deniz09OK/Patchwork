"""Connector of Claude, on a fake service: its own request and answer, the shared protections."""

import json

import pytest
from pydantic import SecretStr

from patchwork.ai.anthropic_format import AnthropicProvider
from patchwork.ai.exchange import MAX_OUTPUT_TOKENS, OUTPUT_SCHEMA
from patchwork.ai.online import list_online_models, parse_online_address
from patchwork.ai.programs import SERVICES
from patchwork.ai.types import ProviderError, ProviderProblem
from tests.unit.online_fakes import FAKE_KEYS, FakeService, claude, service, waits
from tests.unit.test_ai_online import SECRET, failure, generate

__all__ = ["service", "waits"]  # fixtures

CLAUDE = SERVICES["anthropic"]
KEY = FAKE_KEYS["anthropic"]
OK = (200, claude("text"), {})
FORMAT = {"type": "json_schema", "schema": OUTPUT_SCHEMA}


def provider(*, on_wait=None) -> AnthropicProvider:
    return AnthropicProvider(
        CLAUDE,
        address=parse_online_address(CLAUDE.default_url),
        key=SecretStr(KEY),
        model="claude-haiku-5-5",
        on_wait=on_wait,
    )


@pytest.mark.asyncio
async def test_the_exact_request(service: FakeService) -> None:
    service.will(OK)

    assert await generate(provider()) == "text"

    (request,) = service.requests
    assert service.lines == ["POST https://api.anthropic.com/v1/messages"]
    assert request.headers["authorization"] == f"Bearer {KEY}"
    assert request.headers["anthropic-version"] == "2026-10-21"
    assert not {"x-api-key", "anthropic-workspace-id", "anthropic-beta"} & set(request.headers)
    assert KEY not in request.content.decode()
    assert service.bodies == [
        {
            "model": "claude-haiku-5-5",
            "max_tokens": MAX_OUTPUT_TOKENS,
            "system": "the rules",
            "messages": [{"role": "user", "content": "the text"}],
            "output_config": {"effort": "low", "format": FORMAT},
        }
    ]


@pytest.mark.asyncio
async def test_the_list_of_the_models_has_the_same_headers(service: FakeService) -> None:
    service.will((200, {"data": [{"type": "model", "id": "claude-haiku-5-5"}]}, {}))
    address = parse_online_address(CLAUDE.default_url)

    names = await list_online_models(CLAUDE, address, SecretStr(KEY), timeout_seconds=5)

    assert names == ("claude-haiku-5-5",)
    assert service.lines == ["GET https://api.anthropic.com/v1/models"]
    assert service.requests[0].headers["anthropic-version"] == "2026-10-21"
    assert service.requests[0].headers["authorization"] == f"Bearer {KEY}"


@pytest.mark.asyncio
async def test_a_second_try_without_the_effort_then_the_same_form(service: FakeService) -> None:
    service.will((400, {"error": SECRET}, {}), OK)
    ai = provider()

    assert [await generate(ai) for _ in range(3)] == ["text"] * 3

    first, *others = service.bodies
    assert first["output_config"].pop("effort") == "low"
    assert others == [first] * 3 and first["output_config"] == {"format": FORMAT}


@pytest.mark.asyncio
async def test_the_text_is_in_the_last_block_of_text(service: FakeService) -> None:
    content = [
        {"type": "thinking", "thinking": "", "signature": SECRET},
        {"type": "text", "text": "first"},
        "strange",
        {"type": "text", "text": "last"},
        {"type": "later_kind", "text": SECRET},
    ]
    service.will((200, claude(content=content), {}))

    assert await generate(provider()) == "last"


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", ["max_tokens", "model_context_window_exceeded"])
async def test_a_truncated_answer(service: FakeService, reason) -> None:
    service.will((200, claude("{", stop_reason=reason), {}))

    assert (await failure(provider())).problem is ProviderProblem.CUT


@pytest.mark.asyncio
async def test_a_refusal_is_said_once_and_without_its_text(service: FakeService, waits) -> None:
    body = claude(SECRET, stop_reason="refusal", stop_details={"explanation": SECRET})
    service.will((200, body, {}))

    error = await failure(provider(on_wait=lambda text: None))

    assert error.problem is ProviderProblem.REFUSAL and not error.final
    assert "Anthropic refused to explain a text" in str(error)
    assert len(service.requests) == 1 and waits == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("body", "message"),
    [
        *(
            (claude("text", stop_reason=reason), "Anthropic stopped before the end")
            for reason in (
                "schema_enforcement_failed",
                "tool_use",
                "pause_turn",
                "stop_sequence",
                "later_reason",
                ["end_turn"],
                {"end_turn": 1},
                1,
                True,
            )
        ),
        ({"type": "error", "error": {"message": SECRET}}, "answered with an error"),
        (claude("text", stop_reason=None), "invalid response"),
        (claude(None), "invalid response"),
        (claude(3), "invalid response"),
        (claude(content=[]), "invalid response"),
        (claude(content=SECRET), "invalid response"),
        (claude(content=[{"type": "thinking", "thinking": SECRET}]), "invalid response"),
        ([SECRET], "invalid response"),
        (b"[" * 40_000, "invalid response"),
    ],
)
async def test_an_answer_that_is_not_accepted(service: FakeService, body, message) -> None:
    service.will((200, body, {}))

    assert message in str(await failure(provider()))


@pytest.mark.asyncio
@pytest.mark.parametrize("escaped", [False, True])
async def test_an_answer_that_repeats_the_key_is_refused(service: FakeService, escaped) -> None:
    text = json.dumps({"summary": KEY})
    service.will((200, claude(text.replace("a", "\\u0061") if escaped else text), {}))
    if escaped:
        assert KEY not in json.dumps(service.answers[0][1])

    assert "repeated the key" in str(await failure(provider()))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "final", "problem"),
    [
        (401, True, ProviderProblem.KEY),
        (402, True, ProviderProblem.ANSWER),
        (403, True, ProviderProblem.ANSWER),
        (404, False, ProviderProblem.ANSWER),
        (429, True, ProviderProblem.ANSWER),
        (500, False, ProviderProblem.ANSWER),
        (529, False, ProviderProblem.ANSWER),
    ],
)
async def test_the_refusals_are_the_ones_of_every_service(
    service: FakeService, waits, status, final, problem
) -> None:
    service.will((status, {"error": f"{SECRET} {KEY}"}, {}))

    error = await failure(provider(on_wait=lambda text: None))

    assert (error.status, error.final, error.problem) == (status, final, problem)
    assert len(service.requests) == 1 and waits == []


@pytest.mark.asyncio
async def test_a_wait_and_a_redirect(service: FakeService, waits) -> None:
    service.will((529, {}, {"Retry-After": "7"}), OK)
    assert await generate(provider(on_wait=lambda text: None)) == "text" and waits == [7.0]

    service.will((307, {}, {"Location": "https://evil.example/"}))
    assert "Redirect refused" in str(await failure(provider()))
    assert {request.url.host for request in service.requests} == {"api.anthropic.com"}


def test_the_key_is_not_in_the_representations() -> None:
    ai = provider()

    for item in (ai, ai._chat, vars(ai), vars(ai._chat)):
        assert KEY not in repr(item)
    assert issubclass(ProviderError, Exception) and ai.kind == "remote"
