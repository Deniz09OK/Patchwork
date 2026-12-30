"""Connector of the local programs that use the format of OpenAI: LM Studio, Docker Model Runner,
llama.cpp, vLLM and others. No request goes to OpenAI: the protections are in ``loopback.py``.

Two requests exist, no other one: ``POST <address>/chat/completions``, and ``GET <address>/models``,
which only ``patchwork ai test`` uses, to show the names of the models.
"""

from typing import Any

import httpx

from patchwork.ai.loopback import (
    OUTPUT_SCHEMA,
    LoopbackAddress,
    LoopbackEndpoint,
    LoopbackProvider,
    chat_messages,
    invalid_response,
    read_object,
)
from patchwork.ai.programs import Program
from patchwork.ai.types import Prompt, ProviderError

CHAT_PATH = "/chat/completions"
MODELS_PATH = "/models"
MAX_LIST_BYTES = 1024 * 1024
# A server that does not know a field can refuse the whole request with one of these codes.
_FIELD_REFUSED = {400, 422}


class OpenAIFormatProvider(LoopbackProvider):
    """Local provider for every program with this format, on the loopback only."""

    def __init__(
        self,
        program: Program,
        *,
        base_url: str,
        model: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(
            program, base_url=base_url, chat_path=CHAT_PATH, model=model, transport=transport
        )

    def _document(self, prompt: Prompt, max_tokens: int) -> dict[str, object]:
        return {
            "model": self.model,
            "messages": chat_messages(prompt),
            "stream": False,
            "temperature": 0,
            "seed": 0,
            "max_tokens": max_tokens,
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "remediation", "strict": True, "schema": OUTPUT_SCHEMA},
            },
            "reasoning_effort": "none",  # without it, some models think longer than the time limit
        }

    async def _ask(self, document: dict[str, object], *, cap: int, timeout_seconds: float) -> bytes:
        """One more try without ``reasoning_effort`` after a refusal, in the same total time."""
        try:
            return await super()._ask(document, cap=cap, timeout_seconds=timeout_seconds)
        except ProviderError as error:
            if error.status not in _FIELD_REFUSED:
                raise
        simpler = {key: value for key, value in document.items() if key != "reasoning_effort"}
        return await super()._ask(simpler, cap=cap, timeout_seconds=timeout_seconds)

    def _text(self, envelope: dict[str, Any]) -> str:
        choices = envelope.get("choices")
        choice = choices[0] if isinstance(choices, list) and choices else None
        if not isinstance(choice, dict):
            raise invalid_response(self.label)
        if choice.get("finish_reason") == "length":  # the content can then be absent
            raise self._truncated()
        message = choice.get("message")
        text = message.get("content") if isinstance(message, dict) else None
        if not isinstance(text, str):
            raise invalid_response(self.label)
        return text  # reasoning, reasoning_content and any other field are ignored


async def list_models(
    address: LoopbackAddress,
    *,
    label: str,
    timeout_seconds: float,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[str, ...]:
    """The names that the server gives, once each. They are untrusted: check them before use."""
    endpoint = LoopbackEndpoint(address, "GET", MODELS_PATH, label=label, transport=transport)
    body = await endpoint.send(None, cap=MAX_LIST_BYTES, timeout_seconds=timeout_seconds)
    entries = read_object(body, label).get("data")
    if entries is None:
        entries = []  # Ollama without a model
    if not isinstance(entries, list):
        raise invalid_response(label)
    names = [entry.get("id") for entry in entries if isinstance(entry, dict)]
    return tuple(dict.fromkeys(name for name in names if isinstance(name, str)))
