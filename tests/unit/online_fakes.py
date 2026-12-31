"""Fake online services: nothing leaves this computer, and every key is invented."""

import json
from collections.abc import Iterator

import httpx
import pytest

from patchwork.ai import online
from patchwork.settings import KEYS
from tests.unit.test_ai_connectors import envelope

# In pieces: GitHub refuses a text that looks like a real key.
FAKE_KEYS = {
    "groq": "gsk_" + "x" * 52,
    "mistral": "m" * 32,
    "openrouter": "sk-" + "or-v1-" + "0" * 64,
    "scaleway": "-".join(("1" * 8, "2" * 4, "3" * 4, "4" * 4, "5" * 12)),
    "ovhcloud": "eyJ" + "o" * 60,
    "openai": "sk-" + "proj-" + "p" * 60,
    "anthropic": "sk-" + "ant-" + "a" * 60,
    "other-online": "fake-key-of-another-service",
}
OTHER_URL = "https://ai.example.com/v1"
HOSTS = {
    "groq": "api.groq.com",
    "mistral": "api.mistral.ai",
    "openrouter": "openrouter.ai",
    "scaleway": "api.scaleway.ai",
    "ovhcloud": "oai.endpoints.kepler.ai.cloud.ovh.net",
    "openai": "api.openai.com",
    "anthropic": "api.anthropic.com",
    "other-online": "ai.example.com",
}
PATHS = {"groq": "/openai/v1", "openrouter": "/api/v1"}  # /v1 for the other ones
MODEL = "vendor/model-1:free"

REASONS = {"stop": "end_turn", "length": "max_tokens"}


def claude(text: object = "ok", **fields: object) -> dict[str, object]:
    """An answer of the Messages API of Anthropic."""
    return {
        "id": "msg_x",
        "type": "message",
        "role": "assistant",
        "content": [{"type": "text", "text": text}],
        "stop_reason": "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": 1, "output_tokens": 1},
        **fields,
    }


def answer_of(name: str, text: object = "ok", reason: object = "stop") -> dict[str, object]:
    """The answer of a service, in its own format."""
    if name == "anthropic":
        own = REASONS.get(reason, reason) if isinstance(reason, str) else reason
        return claude(text, stop_reason=own)
    return envelope(text, finish_reason=reason)


Answer = tuple[int, object, dict[str, str]]


class FakeService(httpx.AsyncBaseTransport):
    """Replaces the connection. The last answer is repeated; an exception is raised."""

    def __init__(self) -> None:
        self.answers: list[Answer | Exception] = []
        self.requests: list[httpx.Request] = []

    def will(self, *answers: Answer | Exception) -> "FakeService":
        self.answers = list(answers)
        return self

    @property
    def lines(self) -> list[str]:
        return [f"{request.method} {request.url}" for request in self.requests]

    @property
    def bodies(self) -> list[dict]:
        return [json.loads(request.content) for request in self.requests if request.content]

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        self.requests.append(request)
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, Exception):
            raise answer
        status, body, headers = answer
        content = body if isinstance(body, bytes) else json.dumps(body).encode()
        sent = {"Content-Type": "application/json", **headers}
        return httpx.Response(status, headers=sent, stream=httpx.ByteStream(content))


@pytest.fixture
def service(monkeypatch) -> FakeService:
    fake = FakeService()
    monkeypatch.setattr(online, "open_transport", lambda: fake)
    return fake


@pytest.fixture
def waits(monkeypatch) -> Iterator[list[float]]:
    """The waits that are asked for, without waiting."""
    asked: list[float] = []

    async def sleep(seconds: float) -> None:
        asked.append(seconds)

    monkeypatch.setattr("patchwork.ai.online.asyncio.sleep", sleep)
    yield asked


def settings_of(name: str, *, agreement: str = "yes", model: str = MODEL, **others: str) -> str:
    """A settings file with this service, and the invented keys of **all** the services."""
    lines = {
        "PATCHWORK_AI_PROVIDER": name,
        "PATCHWORK_AI_MODEL": model,
        "PATCHWORK_AI_ONLINE": agreement,
        "PATCHWORK_AI_URL": OTHER_URL if name == "other-online" else "",
        **{KEYS[service]: key for service, key in FAKE_KEYS.items()},
        **others,
    }
    return "".join(f"{key}={value}\n" for key, value in lines.items())
