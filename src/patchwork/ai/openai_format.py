"""The format of OpenAI, for the local programs (LM Studio, Docker Model Runner, llama.cpp, vLLM and
others) and for the online services, whose connection is in ``online.py``.

Two requests exist, no other one: ``POST <address>/chat/completions``, and ``GET <address>/models``,
which only ``patchwork ai test`` uses, to show the names of the models.
"""

from typing import Any, ClassVar

import httpx

from patchwork.ai.exchange import (
    OUTPUT_SCHEMA,
    ChatProvider,
    Endpoint,
    chat_messages,
    invalid_response,
    read_object,
)
from patchwork.ai.loopback import LoopbackAddress, LoopbackEndpoint, loopback_chat
from patchwork.ai.programs import Program
from patchwork.ai.types import Prompt, ProviderError

CHAT_PATH = "/chat/completions"
MODELS_PATH = "/models"
MAX_LIST_BYTES = 1024 * 1024
# A server that does not know a field can refuse the whole request with one of these codes.
_FIELD_REFUSED = {400, 422}


class OpenAIFormat(ChatProvider):
    """The bodies and the answers of this format."""

    #: The fields that the second try leaves out.
    optional_fields: ClassVar[frozenset[str]] = frozenset({"reasoning_effort"})
    _simpler = False  # these fields are left out
    _hopeless = False  # the server refuses both forms: there is no other second try

    def _document(self, prompt: Prompt, max_tokens: int) -> dict[str, object]:
        return {
            "model": self.model,
            "messages": chat_messages(prompt),
            "stream": False,
            "temperature": 0,
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "remediation", "strict": True, "schema": OUTPUT_SCHEMA},
            },
            **self._own_fields(max_tokens),
        }

    def _own_fields(self, max_tokens: int) -> dict[str, object]:
        # Without reasoning_effort, some models think longer than the time limit.
        return {"seed": 0, "max_tokens": max_tokens, "reasoning_effort": "none"}

    async def _ask(self, document: dict[str, object], *, cap: int, timeout_seconds: float) -> bytes:
        """One more try without the optional fields after a refusal, in the same total time.

        The form without these fields is kept for the next texts, unless it is refused too.
        """
        simpler = self._without_optional(document)
        if self._simpler:
            return await super()._ask(simpler, cap=cap, timeout_seconds=timeout_seconds)
        try:
            return await super()._ask(document, cap=cap, timeout_seconds=timeout_seconds)
        except ProviderError as error:
            if self._hopeless or error.status not in _FIELD_REFUSED:
                raise
        self._simpler = True
        try:
            return await super()._ask(simpler, cap=cap, timeout_seconds=timeout_seconds)
        except ProviderError as error:
            if error.status in _FIELD_REFUSED:
                self._simpler, self._hopeless = False, True
            raise

    def _without_optional(self, document: dict[str, object]) -> dict[str, object]:
        return {key: value for key, value in document.items() if key not in self.optional_fields}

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


class OpenAIFormatProvider(OpenAIFormat):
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
            name=program.name,
            label=program.label,
            model=model,
            chat=loopback_chat(
                program, base_url=base_url, path=CHAT_PATH, model=model, transport=transport
            ),
        )


async def read_models(
    endpoint: Endpoint, *, label: str, cap: int, timeout_seconds: float
) -> tuple[str, ...]:
    """The names that a server gives, once each. They are untrusted: check them before use."""
    body = await endpoint.send(None, cap=cap, timeout_seconds=timeout_seconds)
    entries = read_object(body, label).get("data")
    if entries is None:
        entries = []  # Ollama without a model
    if not isinstance(entries, list):
        raise invalid_response(label)
    names = [entry.get("id") for entry in entries if isinstance(entry, dict)]
    return tuple(dict.fromkeys(name for name in names if isinstance(name, str)))


async def list_models(
    address: LoopbackAddress,
    *,
    label: str,
    timeout_seconds: float,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[str, ...]:
    """The names of the models of a local program."""
    endpoint = LoopbackEndpoint(address, "GET", MODELS_PATH, label=label, transport=transport)
    return await read_models(
        endpoint, label=label, cap=MAX_LIST_BYTES, timeout_seconds=timeout_seconds
    )
