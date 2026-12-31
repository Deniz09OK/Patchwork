"""Connector of Ollama: its own API, on ``POST /api/chat`` only.

The protections are in ``loopback.py`` and ``exchange.py``. Nothing is downloaded: this module never
does a ``pull`` and calls no other entry point.
"""

from typing import Any

import httpx

from patchwork.ai.exchange import OUTPUT_SCHEMA, ChatProvider, chat_messages, invalid_response
from patchwork.ai.loopback import loopback_chat
from patchwork.ai.programs import OLLAMA
from patchwork.ai.types import Prompt

DEFAULT_BASE_URL = "http://127.0.0.1:11434"
# First model (docs/ai.md, section 5): official tag of the library of Ollama (Apache 2.0).
DEFAULT_MODEL = "qwen3.5:4b-q4_K_M"
CHAT_PATH = "/api/chat"


class OllamaProvider(ChatProvider):
    """Local provider: only talks to the HTTP API of Ollama, on the loopback."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_BASE_URL,
        model: str = DEFAULT_MODEL,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(
            name=OLLAMA.name,
            label=OLLAMA.label,
            model=model,
            chat=loopback_chat(
                OLLAMA, base_url=base_url, path=CHAT_PATH, model=model, transport=transport
            ),
        )

    def _document(self, prompt: Prompt, max_tokens: int) -> dict[str, object]:
        return {
            "model": self.model,
            "messages": chat_messages(prompt),
            "stream": False,
            "think": False,  # the reasoning of the model is neither useful nor kept
            "format": OUTPUT_SCHEMA,
            "options": {"temperature": 0, "seed": 0, "num_predict": max_tokens},
        }

    def _text(self, envelope: dict[str, Any]) -> str:
        message = envelope.get("message")
        if (
            envelope.get("done") is not True
            or not isinstance(message, dict)
            or message.get("role") != "assistant"
            or not isinstance(message.get("content"), str)
        ):
            raise invalid_response(self.label)
        if envelope.get("done_reason") == "length":
            raise self._truncated()
        text: str = message["content"]
        return text  # message.thinking and any other field are ignored
