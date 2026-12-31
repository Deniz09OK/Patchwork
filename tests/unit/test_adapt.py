"""Orchestration de l'adaptation côté CLI : cache protégé, comptes, réglages, état."""

import asyncio
import sqlite3
from dataclasses import replace
from pathlib import Path

import pytest

from patchwork.adapt import (
    CACHE_WARNING,
    AIConfigError,
    AIPlan,
    GuardedCache,
    adapt_remediations,
    make_provider,
    prepare_ai,
    status_lines,
)
from patchwork.ai.ollama import DEFAULT_MODEL, OllamaProvider
from patchwork.ai.types import ProviderError
from patchwork.cve.cache import SQLiteCache
from patchwork.cve.service import CVEAssessment
from patchwork.models import Component, Confidence, CVEFinding, Severity
from patchwork.settings import Settings, SettingsError, load_settings
from tests.unit import report_cases as cases
from tests.unit.ai_helpers import raw
from tests.unit.test_ai_service import DictCache, ScriptedProvider

GOOD = raw(
    {
        "summary": "Mettre à jour le composant concerné.",
    }
)


# --- Réglages ---


def test_the_real_provider_is_the_local_ollama_one_and_needs_no_network() -> None:
    provider = make_provider("qwen3.5:2b-q4_K_M")

    assert isinstance(provider, OllamaProvider) and provider.model == "qwen3.5:2b-q4_K_M"


@pytest.mark.parametrize("model", ["", "a b", "-x", "x" * 101, "é"])
def test_an_invalid_model_name_is_a_config_error_with_a_fixed_message(model: str) -> None:
    with pytest.raises(AIConfigError, match="model name"):
        make_provider(model)


def test_prepare_ai_chooses_the_default_model_and_the_cache_mode() -> None:
    default = prepare_ai(None, no_cache=False, settings=Settings())
    custom = prepare_ai("autre:1b", no_cache=True, settings=Settings())

    assert default.model == DEFAULT_MODEL and default.use_cache is True
    assert custom.model == "autre:1b" and custom.use_cache is False
    assert isinstance(default.provider, OllamaProvider)


def test_the_option_comes_before_the_model_of_the_settings(tmp_path: Path) -> None:
    settings = load_settings(tmp_path / ".env", {"PATCHWORK_AI_MODEL": "chosen:1b"})
    refused = load_settings(tmp_path / ".env", {"PATCHWORK_AI_MODEL": "not a model"})

    assert prepare_ai(None, no_cache=False, settings=settings).model == "chosen:1b"
    assert prepare_ai("option:1b", no_cache=False, settings=settings).model == "option:1b"
    assert prepare_ai("option:1b", no_cache=False, settings=refused).model == "option:1b"
    with pytest.raises(SettingsError, match=r"^PATCHWORK_AI_MODEL \(environment\) is not a valid"):
        prepare_ai(None, no_cache=False, settings=refused)


# --- Cache protégé ---


def test_the_cache_is_opened_lazily_and_only_once() -> None:
    opened: list[int] = []

    def open_cache() -> DictCache:
        opened.append(1)
        return DictCache()

    guarded = GuardedCache(open_cache)
    assert opened == []  # rien à la construction

    guarded.set("ai", "k", "v")
    assert guarded.get("ai", "k", ttl_seconds=10) == "v"
    assert opened == [1] and not guarded.failed


@pytest.mark.parametrize(
    "error", [sqlite3.OperationalError("locked"), PermissionError("x"), OSError("y")]
)
def test_an_open_failure_disables_the_cache_without_raising(error: Exception) -> None:
    calls: list[int] = []

    def open_cache() -> DictCache:
        calls.append(1)
        raise error

    guarded = GuardedCache(open_cache)

    assert guarded.get("ai", "k", ttl_seconds=10) is None
    guarded.set("ai", "k", "v")
    assert guarded.get("ai", "k", ttl_seconds=10) is None
    assert guarded.failed and calls == [1]  # une seule tentative d'ouverture


@pytest.mark.parametrize("method", ["get", "set"])
def test_a_storage_failure_disables_the_cache_for_good(method: str) -> None:
    class Broken(DictCache):
        def get(self, source, key, *, ttl_seconds):
            self.gets.append((source, key, ttl_seconds))
            raise sqlite3.OperationalError("database is locked")

        def set(self, source, key, payload):
            self.sets.append((source, key, payload))
            raise OSError("disk full")

    broken = Broken()
    guarded = GuardedCache(lambda: broken)

    if method == "get":
        assert guarded.get("ai", "k", ttl_seconds=1) is None
    else:
        guarded.set("ai", "k", "v")
    guarded.get("ai", "k", ttl_seconds=1)
    guarded.set("ai", "k", "v")

    assert guarded.failed
    assert len(broken.gets) + len(broken.sets) == 1  # après la première panne, plus d'accès


@pytest.mark.parametrize("error", [RuntimeError("bug"), ValueError("bug"), KeyError("bug")])
def test_only_storage_errors_are_absorbed(error: Exception) -> None:
    class Buggy(DictCache):
        def get(self, source, key, *, ttl_seconds):
            raise error

        def set(self, source, key, payload):
            raise error

    guarded = GuardedCache(lambda: Buggy())

    with pytest.raises(type(error)):
        guarded.get("ai", "k", ttl_seconds=1)
    with pytest.raises(type(error)):
        guarded.set("ai", "k", "v")
    assert not guarded.failed

    def opening() -> DictCache:
        raise error

    with pytest.raises(type(error)):
        GuardedCache(opening).get("ai", "k", ttl_seconds=1)


def test_the_real_sqlite_cache_works_through_the_guard(tmp_path: Path) -> None:
    guarded = GuardedCache(lambda: SQLiteCache(tmp_path / "cache.sqlite3"))

    guarded.set("ai", "k", "texte")

    assert guarded.get("ai", "k", ttl_seconds=60) == "texte" and not guarded.failed


# --- Adaptation ---


def assessment_and_components() -> tuple[CVEAssessment, tuple[Component, ...]]:
    components = (cases.NGINX, cases.JQUERY)
    findings = (
        CVEFinding(
            cve_id="CVE-2026-0001",
            description="d",
            component=cases.NGINX,
            severity=Severity.HIGH,
            priority=1,
            cvss=7.5,
            kev=False,
            epss=0.1,
            confidence=Confidence.PROBABLE,
        ),
    )
    return CVEAssessment(findings=findings, assessed=components), components


def adapt(provider, *, no_cache: bool = False, cache: DictCache | None = None):
    assessment, components = assessment_and_components()
    plan = AIPlan(provider, "Ollama", DEFAULT_MODEL, use_cache=not no_cache)
    return asyncio.run(
        adapt_remediations(
            cases.engine(),
            components,
            assessment,
            plan=plan,
            open_cache=lambda: cache if cache is not None else DictCache(),
        )
    )


def test_every_eligible_remediation_is_adapted_once_and_counted() -> None:
    provider = ScriptedProvider(GOOD)

    run = adapt(provider)

    assert run.provider == "scripted" and run.model == DEFAULT_MODEL
    assert run.adapted == 3 and run.fallback == 0 and run.warnings == () and not run.cache_failed
    assert len(provider.calls) == 3  # nginx, jquery et la CVE : un appel chacun


@pytest.mark.parametrize("works", [True, False])
def test_a_remediation_published_twice_is_adapted_once_and_counted_twice(works: bool) -> None:
    provider = ScriptedProvider(GOOD if works else ProviderError("x"))
    assessment, components = assessment_and_components()
    twice = replace(assessment, findings=assessment.findings * 2)  # as two CVEs of one entry
    plan = AIPlan(provider, "Ollama", DEFAULT_MODEL, use_cache=False)

    run = asyncio.run(
        adapt_remediations(cases.engine(), components, twice, plan=plan, open_cache=DictCache)
    )

    assert (run.adapted, run.fallback) == ((4, 0) if works else (0, 4))
    assert len(provider.calls) == (3 if works else 2)  # given up after two errors


@pytest.mark.parametrize("use_cache", [True, False])
@pytest.mark.parametrize("answer", ["accepted", "refused", "failed"])
def test_a_text_at_two_places_is_asked_once(answer: str, use_cache: bool) -> None:
    """The same entry and version: the two components only differ by what the scan saw."""
    provider = ScriptedProvider(
        {"accepted": GOOD, "refused": "no JSON", "failed": ProviderError("x")}[answer]
    )
    places = (cases.NGINX, replace(cases.NGINX, confidence=Confidence.CONFIRMED))
    engine = cases.engine()
    pairs = [(engine.remediate_component(place), place) for place in places]
    asked: list[tuple[int, int]] = []

    run = asyncio.run(
        adapt_remediations(
            engine,
            places,
            None,
            plan=AIPlan(provider, "Ollama", DEFAULT_MODEL, use_cache=use_cache),
            open_cache=DictCache,
            on_text=lambda position, total: asked.append((position, total)),
        )
    )

    outcomes = [run.context.outcome_for(*pair) for pair in pairs]
    assert len(set(pairs)) == 2 and len(provider.calls) == 1 and asked == [(1, 1)]
    assert [item.remediation for item in outcomes] == [pair[0] for pair in pairs]
    assert outcomes[0].adapted == outcomes[1].adapted
    assert outcomes[0].warning == outcomes[1].warning
    assert (run.adapted, run.fallback) == ((2, 0) if answer == "accepted" else (0, 2))


def progress(provider, cache: DictCache, *, use_cache: bool = True) -> list[tuple[int, int]]:
    assessment, components = assessment_and_components()
    twice = replace(assessment, findings=assessment.findings * 2)
    shown: list[tuple[int, int]] = []
    asyncio.run(
        adapt_remediations(
            cases.engine(),
            components,
            twice,
            plan=AIPlan(provider, "Ollama", DEFAULT_MODEL, use_cache=use_cache),
            open_cache=lambda: cache,
            on_text=lambda position, total: shown.append((position, total)),
        )
    )
    return shown


def test_the_progress_counts_the_different_texts_that_are_really_asked_for() -> None:
    cache = DictCache()

    assert progress(ScriptedProvider(GOOD), cache) == [(1, 3), (2, 3), (3, 3)]
    assert progress(ScriptedProvider(GOOD), cache) == []  # all in the cache
    assert progress(ScriptedProvider(ProviderError("x")), DictCache()) == [(1, 3), (2, 3)]


def test_a_component_without_a_text_is_not_counted() -> None:
    unknown = Component("nginx", None, (), Confidence.POSSIBLE)
    shown: list[tuple[int, int]] = []

    run = asyncio.run(
        adapt_remediations(
            cases.engine(),
            (unknown, cases.NGINX),
            None,
            plan=AIPlan(ScriptedProvider(GOOD), "Ollama", DEFAULT_MODEL, use_cache=False),
            open_cache=DictCache,
            on_text=lambda position, total: shown.append((position, total)),
        )
    )

    assert shown == [(1, 1)] and run.adapted == 1


def test_a_text_of_the_cache_keeps_its_position() -> None:
    cache = DictCache()
    failing = ScriptedProvider(GOOD, ProviderError("x"))
    assert progress(failing, cache) == [(1, 3), (2, 3), (3, 3)]

    assert progress(ScriptedProvider(GOOD), cache) == [(2, 3), (3, 3)]


def test_a_failing_provider_gives_sorted_distinct_fixed_warnings() -> None:
    run = adapt(ScriptedProvider(ProviderError("x")))

    assert run.adapted == 0 and run.fallback == 3
    assert run.warnings == tuple(sorted(set(run.warnings))) and len(run.warnings) == 1
    assert "is unavailable" in run.warnings[0]


def test_the_outcome_lookup_returns_the_precomputed_result() -> None:
    assessment, components = assessment_and_components()
    run = adapt(ScriptedProvider(GOOD))
    engine = cases.engine()
    remediation = engine.remediate_component(components[0])

    outcome = run.context.outcome_for(remediation, components[0])

    assert outcome.remediation == remediation and outcome.adapted is not None
    with pytest.raises(KeyError):  # une paire jamais adaptée : bug du constructeur, jamais masqué
        run.context.outcome_for(engine.remediate_component(components[1]), components[0])
    assert assessment.findings


def test_bypassing_the_cache_never_opens_it() -> None:
    opened: list[int] = []

    def open_cache() -> DictCache:
        opened.append(1)
        return DictCache()

    assessment, components = assessment_and_components()
    plan = AIPlan(ScriptedProvider(GOOD), "Ollama", DEFAULT_MODEL, use_cache=False)
    run = asyncio.run(
        adapt_remediations(cases.engine(), components, assessment, plan=plan, open_cache=open_cache)
    )

    assert opened == [] and not run.cache_failed and run.adapted == 3


def test_a_cache_failure_is_reported_in_the_run() -> None:
    def open_cache() -> DictCache:
        raise sqlite3.OperationalError("locked")

    assessment, components = assessment_and_components()
    plan = AIPlan(ScriptedProvider(GOOD), "Ollama", DEFAULT_MODEL, use_cache=True)

    run = asyncio.run(
        adapt_remediations(cases.engine(), components, assessment, plan=plan, open_cache=open_cache)
    )

    assert run.cache_failed and run.adapted == 3
    assert "unusable" in CACHE_WARNING and "locked" not in CACHE_WARNING


def test_without_a_cve_assessment_only_the_components_are_adapted() -> None:
    provider = ScriptedProvider(GOOD)
    plan = AIPlan(provider, "Ollama", DEFAULT_MODEL, use_cache=False)

    run = asyncio.run(
        adapt_remediations(
            cases.engine(), (cases.NGINX,), None, plan=plan, open_cache=lambda: DictCache()
        )
    )

    assert run.adapted == 1 and len(provider.calls) == 1


# --- État ---


def test_status_lines_describe_the_layer_and_send_nothing(tmp_path: Path) -> None:
    path = tmp_path / "cache.sqlite3"

    absent = " ".join(status_lines(path, tmp_path / ".env", Settings()))
    path.write_bytes(b"")
    present = " ".join(status_lines(path, tmp_path / ".env", Settings()))

    assert "(absent)" in absent and "(present)" in present
    for text in (absent, present):
        assert "Off by default" in text and "in simple words" in text and DEFAULT_MODEL in text
        assert "Limits: 180 s per call" in text and "install it yourself" in text
        assert "30 days" in text and "Online AI allowed: no (default)" in text
