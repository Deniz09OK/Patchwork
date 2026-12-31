"""One real try of the chosen AI, on a fixed example: ``patchwork ai test``.

The instructions and the checks are the ones of a scan, but nothing is scanned, the cache is not
used. The time limit is the one of a scan. No text of the server or of the model is
shown, except the names of the models that have the right format.
"""

from dataclasses import dataclass, replace
from enum import StrEnum
from time import perf_counter

from patchwork.adapt import MODEL_OPTION, ChosenAI, model_argument
from patchwork.ai.exchange import CUT_ADVICE, is_model_name
from patchwork.ai.loopback import LoopbackAddress, is_online_model
from patchwork.ai.online import BUSY, OnlineAddress, list_online_models
from patchwork.ai.openai_format import list_models
from patchwork.ai.programs import OLLAMA, Service
from patchwork.ai.prompt import build_prompt
from patchwork.ai.types import (
    AdaptationRequest,
    OutputRejectedError,
    ProviderError,
    ProviderProblem,
)
from patchwork.ai.validate import MAX_RAW_BYTES, validate_output
from patchwork.models import Component, Confidence
from patchwork.remediation.engine import RemediationEngine
from patchwork.settings import KEYS, MODEL, URL

SLOW_SECONDS = 60.0  # after that, the user is warned that a scan can be long
LIST_TIMEOUT_SECONDS = 10.0
MAX_NAMES = 20
EXAMPLE = Component("nginx", "1.18.0", (), Confidence.CONFIRMED)
# With one of these codes, the server may not have the model.
_MODEL_REFUSED = {400, 404, 422}
_KEPT = "A scan would show the text of the knowledge base, without an explanation."


class Verdict(StrEnum):
    WORKS = "works"
    SETTING = "setting"  # the model is missing or unknown, or the key is refused
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class CheckResult:
    verdict: Verdict
    lines: tuple[str, ...]


async def check_ai(ai: ChosenAI, engine: RemediationEngine) -> CheckResult:
    """Sends one request to the AI, and asks for the names of its models if this one is missing.

    ``SettingsError`` if the address, the agreement or the key is missing.
    """
    return await _Check(ai, engine).run()


class _Check:
    def __init__(self, ai: ChosenAI, engine: RemediationEngine) -> None:
        ai.require()
        self._ai = ai
        self._label = ai.program.label
        self._engine = engine
        self._place = ai.settings.place

    async def run(self) -> CheckResult:
        if self._ai.model is None:
            return await self._model_missing("No model is chosen.")
        request = AdaptationRequest.from_remediation(
            self._engine.remediate_component(EXAMPLE), EXAMPLE
        )
        provider = self._ai.provider()  # it never waits: the user reads the delay
        start = perf_counter()
        try:
            text = await provider.generate(
                build_prompt(request),
                max_output_bytes=MAX_RAW_BYTES,
                timeout_seconds=self._ai.time_limit,
            )
        except ProviderError as error:
            return await self._refused(error, self._ai.model)
        elapsed = perf_counter() - start
        try:
            validate_output(text, request)
        except OutputRejectedError as error:
            return _failed(
                f"The model answered, but its explanation was refused. {error}",
                f"{_KEPT} Run this command again, or choose another model.",
            )
        mode = "online" if self._ai.online else "local"
        option = f" {model_argument(self._ai.model)}" if self._ai.model_by_option else ""
        slow = (
            "The first answer is the slowest, because the model is loading. If the next ones are "
            "as slow, a scan can take several minutes: a smaller model would be faster.",
        )
        return CheckResult(
            Verdict.WORKS,
            (
                "It works: an explanation that passes the checks, in "
                f"{max(1, int(elapsed))} second(s).",
                *(slow if elapsed > SLOW_SECONDS and not self._ai.online else ()),
                f"To use it, add this to a scan: --ai {mode}{option} --format html",
            ),
        )

    async def _refused(self, error: ProviderError, model: str) -> CheckResult:
        if error.problem is ProviderProblem.LATE:
            return self._late(self._ai.time_limit)
        if error.status in _MODEL_REFUSED and not self._doubtful(error):
            try:
                names = await self._names()
            except ProviderError:
                pass  # the first error says more
            else:
                if not any(self._same_model(name, model) for name in names):
                    fact = f"{self._label} does not have this model."
                    if self._ai.online and error.status == 404:
                        fact = str(error)  # it can name another cause
                    return self._choose(fact, names, model)
        return self._no_answer(error)

    def _no_answer(self, error: ProviderError) -> CheckResult:
        """What the error means, and what to do."""
        program = self._ai.program
        if error.problem is ProviderProblem.CUT:
            return _failed(str(error), CUT_ADVICE)
        if isinstance(program, Service):
            return self._service_failure(error, program)
        if error.problem is ProviderProblem.UNREACHABLE:
            return _failed(
                f"{self._label} does not answer at {self._ai.shown_address}.",
                f"To start it: {program.start}.",
                f"If its address is different, write it in {self._place(URL)}.",
            )
        if error.problem is ProviderProblem.KEY:
            return _failed(str(error), "Turn off the key in the settings of this program.")
        advice = f"{_KEPT} Run this command again, or choose another model."
        if error.status == 404:
            advice = f"If the address is wrong, write the right one in {self._place(URL)}."
        return _failed(str(error), advice)

    def _service_failure(self, error: ProviderError, service: Service) -> CheckResult:
        if error.problem is ProviderProblem.KEY:
            page = f", or create another one: {service.keys_page}" if service.keys_page else ""
            return CheckResult(
                Verdict.SETTING,
                (str(error), f"Check {self._place(KEYS[service.name])}{page}."),
            )
        if error.problem is ProviderProblem.UNREACHABLE:
            address = "" if service.default_url else f" Check also {self._place(URL)}."
            return _failed(
                str(error),
                "Check your Internet connection. Patchwork uses no proxy, and refuses a "
                f"certificate that it cannot verify.{address}",
            )
        kept = () if self._ai.model is None else (_KEPT,)
        if self._doubtful(error) and service.causes_of_400:
            return _failed(str(error), service.causes_of_400, *kept)
        if error.problem is ProviderProblem.REFUSAL:
            return _failed(str(error), f"{_KEPT} Another model can accept it.")
        if error.status in {402, 403, 429, *BUSY}:
            return _failed(str(error), *self._in_a_scan(error))
        return _failed(str(error), f"{_KEPT} Run this command again, or choose another model.")

    def _doubtful(self, error: ProviderError) -> bool:
        """True if the refusal can come from the account as well as from the model."""
        program = self._ai.program
        return isinstance(program, Service) and bool(program.causes_of_400) and error.status == 400

    def _in_a_scan(self, error: ProviderError) -> tuple[str, ...]:
        """What a scan would do after this refusal. Without a model, there would be no scan."""
        if self._ai.model is None:
            return ("Run this command again later.",) if error.status in {429, *BUSY} else ()
        if error.retry_after is not None and not error.final:
            return ("A scan would wait for this time, then try once more.",)
        return (_KEPT,)

    def _late(self, limit: float) -> CheckResult:
        advice = (
            "Run this command again. If it is still too slow, choose a smaller model."
            if self._ai.online
            else "Run this command again: the first answer is the slowest, because the model is "
            "loading. If it is still too slow, choose a smaller model."
        )
        return _failed(
            f"No answer after {limit:g} seconds. {_KEPT}",
            advice,
        )

    async def _names(self) -> tuple[str, ...]:
        address, program = self._ai.address, self._ai.program
        if isinstance(program, Service):
            assert isinstance(address, OnlineAddress)
            names = await list_online_models(
                program, address, self._ai.key(), timeout_seconds=LIST_TIMEOUT_SECONDS
            )
            # The free models first, in the order of the service.
            return tuple(sorted(names, key=lambda name: not name.endswith(":free")))
        assert isinstance(address, LoopbackAddress)
        if self._ai.program is OLLAMA:  # it also gives its models in the format of OpenAI
            address = replace(address, path="/v1")
        return await list_models(address, label=self._label, timeout_seconds=LIST_TIMEOUT_SECONDS)

    async def _model_missing(self, fact: str) -> CheckResult:
        try:
            names = await self._names()
        except ProviderError as error:
            if (
                error.problem in {ProviderProblem.UNREACHABLE, ProviderProblem.KEY}
                or error.final
                or self._doubtful(error)
                or error.retry_after is not None
            ):
                return self._no_answer(error)
            return CheckResult(
                Verdict.SETTING,
                (
                    f"{fact} {self._label} did not give the names of its models.",
                    *self._page(),
                    f"Write the name of a model in {self._place(MODEL)}.",
                ),
            )
        return self._choose(fact, names, None)

    def _choose(self, fact: str, names: tuple[str, ...], model: str | None) -> CheckResult:
        """The names of the server that a scan would accept: the other ones are only counted."""
        accepted = [name for name in names if self._accepted(name)]
        shown = accepted[:MAX_NAMES]
        others = len(names) - len(shown)
        lines = [fact]
        program = self._ai.program
        if isinstance(program, Service) and program.suggested in accepted:
            lines.append(f"Suggested: {program.suggested}")
        if shown:
            lines.append(f"Models of {self._label}:")
            lines += [f"  {name}" for name in shown]
            if others:
                lines.append(f"  and {others} other(s)")
            lines.append(
                f"Give one of these names to {MODEL_OPTION}."
                if self._ai.model_by_option
                else f"Write one of these names in {self._place(MODEL)}."
            )
        elif others:
            lines.append(f"Its {others} model(s) have a name that Patchwork does not accept.")
        else:
            lines.append(f"{self._label} has no model yet: add one first.")
        if self._ai.program is OLLAMA and model is not None:
            lines.append(f"To install the model of your choice: ollama pull {model}")
        lines += self._page()
        return CheckResult(Verdict.SETTING, tuple(lines))

    def _accepted(self, name: str) -> bool:
        return is_model_name(name) and (self._ai.online or not is_online_model(name))

    def _page(self) -> list[str]:
        program = self._ai.program
        if not isinstance(program, Service):
            return []
        lines = [f"More about its models: {program.models_page}"] if program.models_page else []
        if program.public_list:
            lines.append(
                f"{program.label} gives this list to everyone: it does not check your key."
            )
        return lines

    def _same_model(self, first: str, second: str) -> bool:
        if self._ai.program is not OLLAMA:
            return first == second
        return _with_tag(first) == _with_tag(second)


def _with_tag(name: str) -> str:
    """The full name for Ollama, which adds ``latest`` and ignores the case."""
    return (name if ":" in name.rpartition("/")[2] else f"{name}:latest").lower()


def _failed(*lines: str) -> CheckResult:
    return CheckResult(Verdict.FAILED, lines)
