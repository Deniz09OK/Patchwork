"""One real try of the chosen AI, on a fixed example: ``patchwork ai test``.

The instructions and the checks are the ones of a scan, but nothing is scanned, the cache is not
used and the time limit is longer, to give the real time. No text of the server or of the model is
shown, except the names of the models that have the right format.
"""

import math
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path
from time import perf_counter

from patchwork.adapt import LocalAI, make_provider
from patchwork.ai.loopback import is_model_name, is_online_model
from patchwork.ai.openai_format import list_models
from patchwork.ai.programs import OLLAMA
from patchwork.ai.prompt import build_prompt
from patchwork.ai.service import DEFAULT_TIMEOUT_SECONDS
from patchwork.ai.types import (
    AdaptationRequest,
    OutputRejectedError,
    ProviderError,
    ProviderProblem,
)
from patchwork.ai.validate import MAX_RAW_BYTES, validate_output
from patchwork.models import Component, Confidence
from patchwork.remediation.engine import RemediationEngine
from patchwork.settings import ENVIRONMENT, MODEL, URL

CHECK_TIMEOUT_SECONDS = 180.0
LIST_TIMEOUT_SECONDS = 10.0
MAX_NAMES = 20
EXAMPLE = Component("nginx", "1.18.0", (), Confidence.CONFIRMED)
# With one of these codes, the server may not have the model.
_MODEL_REFUSED = {400, 404, 422}
_KEPT = "A scan would keep the text of the knowledge base."


class Verdict(StrEnum):
    WORKS = "works"
    MODEL = "model"  # no model is chosen, or the server does not have it
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class CheckResult:
    verdict: Verdict
    lines: tuple[str, ...]


async def check_ai(ai: LocalAI, engine: RemediationEngine, settings_path: Path) -> CheckResult:
    """Sends one request to the AI, and asks for the names of its models if this one is missing.

    ``SettingsError`` if there is no address.
    """
    return await _Check(ai, engine, settings_path).run()


class _Check:
    def __init__(self, ai: LocalAI, engine: RemediationEngine, settings_path: Path) -> None:
        self._ai = ai
        self._label = ai.program.label
        self._engine = engine
        self._settings_path = settings_path
        self._address = ai.required_address()

    async def run(self) -> CheckResult:
        if self._ai.model is None:
            return await self._model_missing("No model is chosen.")
        request = AdaptationRequest.from_remediation(
            self._engine.remediate_component(EXAMPLE), EXAMPLE
        )
        provider = make_provider(self._ai.model, self._ai.program, str(self._address))
        start = perf_counter()
        try:
            text = await provider.generate(
                build_prompt(request),
                max_output_bytes=MAX_RAW_BYTES,
                timeout_seconds=CHECK_TIMEOUT_SECONDS,
            )
        except ProviderError as error:
            return await self._refused(error, self._ai.model)
        elapsed = perf_counter() - start
        if elapsed >= DEFAULT_TIMEOUT_SECONDS:
            return self._late(f"The answer came after {math.ceil(elapsed)} seconds")
        try:
            validate_output(text, request)
        except OutputRejectedError as error:
            return _failed(
                f"The model answered, but its text was refused. {error}",
                f"{_KEPT} Run this command again, or choose another model.",
            )
        return CheckResult(
            Verdict.WORKS,
            (
                f"It works: a text that passes the checks, in {max(1, int(elapsed))} second(s).",
                "To use it, add this to a scan: --ai local --format html",
            ),
        )

    async def _refused(self, error: ProviderError, model: str) -> CheckResult:
        if error.problem is ProviderProblem.LATE:
            return self._late(f"No answer after {CHECK_TIMEOUT_SECONDS:g} seconds")
        if error.status in _MODEL_REFUSED:
            try:
                names = await self._names()
            except ProviderError:
                pass  # the first error says more
            else:
                if not any(self._same_model(name, model) for name in names):
                    return self._choose(f"{self._label} does not have this model.", names, model)
        return self._no_answer(error)

    def _no_answer(self, error: ProviderError) -> CheckResult:
        """What the error means, and what to do."""
        if error.problem is ProviderProblem.UNREACHABLE:
            return _failed(
                f"{self._label} does not answer at {self._address}.",
                f"To start it: {self._ai.program.start}.",
                f"If its address is different, write it in {self._place(URL)}.",
            )
        if error.problem is ProviderProblem.KEY:
            return _failed(str(error), "Turn off the key in the settings of this program.")
        advice = f"{_KEPT} Run this command again, or choose another model."
        if error.status == 404:
            advice = f"If the address is wrong, write the right one in {self._place(URL)}."
        return _failed(str(error), advice)

    def _late(self, fact: str) -> CheckResult:
        return _failed(
            f"{fact}: a scan waits for {DEFAULT_TIMEOUT_SECONDS:g} seconds at most, then keeps the "
            "text of the knowledge base.",
            "Run this command again: the first answer is the slowest, because the model is "
            "loading. If it is still too slow, choose a smaller model.",
        )

    async def _names(self) -> tuple[str, ...]:
        address = self._address
        if self._ai.program is OLLAMA:  # it also gives its models in the format of OpenAI
            address = replace(address, path="/v1")
        return await list_models(address, label=self._label, timeout_seconds=LIST_TIMEOUT_SECONDS)

    async def _model_missing(self, fact: str) -> CheckResult:
        try:
            names = await self._names()
        except ProviderError as error:
            if error.problem in {ProviderProblem.UNREACHABLE, ProviderProblem.KEY}:
                return self._no_answer(error)
            return CheckResult(
                Verdict.MODEL,
                (
                    f"{fact} {self._label} did not give the names of its models.",
                    f"Write the name of a model in {self._place(MODEL)}.",
                ),
            )
        return self._choose(fact, names, None)

    def _choose(self, fact: str, names: tuple[str, ...], model: str | None) -> CheckResult:
        """The names of the server that a scan would accept: the other ones are only counted."""
        accepted = [name for name in names if is_model_name(name) and not is_online_model(name)]
        shown = accepted[:MAX_NAMES]
        others = len(names) - len(shown)
        lines = [fact]
        if shown:
            lines.append(f"Models of {self._label}:")
            lines += [f"  {name}" for name in shown]
            if others:
                lines.append(f"  and {others} other(s)")
            lines.append(f"Write one of these names in {self._place(MODEL)}.")
        elif others:
            lines.append(f"Its {others} model(s) have a name that Patchwork does not accept.")
        else:
            lines.append(f"{self._label} has no model yet: add one first.")
        if self._ai.program is OLLAMA and model is not None:
            lines.append(f"To install the model of your choice: ollama pull {model}")
        return CheckResult(Verdict.MODEL, tuple(lines))

    def _same_model(self, first: str, second: str) -> bool:
        if self._ai.program is not OLLAMA:
            return first == second
        return _with_tag(first) == _with_tag(second)

    def _place(self, name: str) -> str:
        """Where to write a setting: the environment, if it is there, comes before the file."""
        source = self._ai.address_source if name == URL else self._ai.model_source
        if source == ENVIRONMENT:
            return f"the environment variable {name}"
        place = f"{name}, in {self._settings_path}"
        return place if self._ai.file_found else f"{place} (to create it: patchwork ai setup)"


def _with_tag(name: str) -> str:
    """The full name for Ollama, which adds ``latest`` and ignores the case."""
    return (name if ":" in name.rpartition("/")[2] else f"{name}:latest").lower()


def _failed(*lines: str) -> CheckResult:
    return CheckResult(Verdict.FAILED, lines)
