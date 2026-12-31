"""The format of Claude (Anthropic), the only online service of the list without the one of OpenAI.

Only the body of the request and the reading of the answer are here. The connection, the key, the
refusals and the waits are the ones of ``online.py``, as for every online service.
"""

from typing import Any

from patchwork.ai.exchange import MAX_OUTPUT_TOKENS, OUTPUT_SCHEMA, invalid_response
from patchwork.ai.online import OnlineProvider
from patchwork.ai.types import Prompt, ProviderError, ProviderProblem


class AnthropicProvider(OnlineProvider):
    """``POST /messages``: the instructions have their own field, and there is no temperature."""

    # Claude thinks before it answers, and this counts in the limit: twice the one of the other AIs
    # avoids a cut answer. It costs nothing as long as it is not reached.
    max_output_tokens = 2 * MAX_OUTPUT_TOKENS

    def _document(self, prompt: Prompt, max_tokens: int) -> dict[str, object]:
        return {
            "model": self.model,
            "max_tokens": max_tokens,
            "system": prompt.system,
            "messages": [{"role": "user", "content": prompt.user}],
            "output_config": {"effort": "low", **_FORMAT},
        }

    def _without_optional(self, document: dict[str, object]) -> dict[str, object]:
        return {**document, "output_config": _FORMAT}  # older models do not know the effort

    def _answer(self, envelope: dict[str, Any]) -> str:
        reason = envelope.get("stop_reason")
        # Compared one by one: a list or an object cannot be searched in a set.
        if reason == "max_tokens" or reason == "model_context_window_exceeded":
            raise self._truncated()
        if reason == "refusal":
            raise ProviderError(
                f"{self.label} refused to explain a text: its safety rules can stop an answer "
                "about security flaws.",
                problem=ProviderProblem.REFUSAL,
            )
        if envelope.get("error"):
            raise ProviderError(f"{self.label} answered with an error.")
        if reason is None:
            raise invalid_response(self.label)
        if reason != "end_turn":  # also schema_enforcement_failed
            raise ProviderError(f"{self.label} stopped before the end of its answer.")
        content = envelope.get("content")
        blocks = content if isinstance(content, list) else []
        texts = [
            block.get("text")
            for block in blocks
            if isinstance(block, dict) and block.get("type") == "text"
        ]
        if not texts or not isinstance(texts[-1], str):
            raise invalid_response(self.label)
        return texts[-1]  # the thinking and any other block are ignored


_FORMAT: dict[str, object] = {"format": {"type": "json_schema", "schema": OUTPUT_SCHEMA}}
