"""Rapport (schema_version 3, repris à l'identique en 4) : bloc ai, adaptation, v1 et v2 gelés.

Aucun vrai Ollama ni réseau : résultats d'adaptation construits à la main, ou produits par le vrai
``AdaptationService`` avec un fournisseur factice.
"""

# ruff: noqa: E501  (table de mutations : une ligne par cas)

import ast
import asyncio
import copy
import dataclasses
import hashlib
import json
import os
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, get_args

import httpx
import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

import patchwork.report.build as build_module
import patchwork.report.model as model_module
from patchwork.ai.ollama import OllamaProvider
from patchwork.ai.provider import DisabledProvider
from patchwork.ai.service import AdaptationOutcome, AdaptationService, Fallback
from patchwork.ai.types import AdaptedText, AIError, ProviderConfigError, ProviderError
from patchwork.models import Component, Remediation
from patchwork.report.build import AIReportContext, build_report
from patchwork.report.export import (
    UnsupportedSchemaVersionError,
    json_schema,
    load_report,
    render_json,
    render_schema,
    schema_path,
)
from patchwork.report.model import FALLBACK_WARNINGS, FallbackReason, Report
from patchwork.report.model_v2 import Report as ReportV2
from tests.unit import report_cases as cases
from tests.unit.ai_helpers import raw
from tests.unit.report_translations import translated
from tests.unit.test_ai_ollama import FakeTransport
from tests.unit.test_ai_service import COMPONENT as SERVICE_COMPONENT
from tests.unit.test_ai_service import DictCache, ScriptedProvider
from tests.unit.test_ai_service import remediation as service_remediation
from tests.unit.test_report_v2 import MODEL_ONLY as V2_MODEL_ONLY
from tests.unit.test_report_v2 import MUTATIONS as V2_MUTATIONS

GOLDEN = Path(__file__).parent.parent / "fixtures" / "report"
UPDATE = os.environ.get("PATCHWORK_UPDATE_GOLDEN") == "1"
# Empreinte (texte normalisé en LF) du schéma v2 publié : il ne change plus jamais.
V2_SCHEMA_SHA256 = "4b17ddd5de02eab6d2329dac504789cfc91a040c3fd2eeedc3cd171db519bb0b"
ALL_CASES = {**cases.CASES, **cases.ACTIVE_CASES}
SECRET = "S3cr3t-server-text-9.9.9"
PROVIDER = "ollama"
MODEL = "qwen3.5:4b-q4_K_M"
ADAPTED = AdaptedText(
    "Résumé adapté fictif.",
    ("Première étape adaptée.", "Seconde étape adaptée."),
    ("Note à relire.",),
)


def build(name: str, ai: AIReportContext | None = None, **overrides: Any) -> Report:
    arguments = {**ALL_CASES[name](), **overrides}
    return build_report(
        engine=cases.engine(), clock=cases.clock, tool_version="0.1.0", ai=ai, **arguments
    )


def data(report: Report) -> dict[str, Any]:
    return json.loads(render_json(report))


def text(path: Path) -> str:
    return path.read_bytes().decode("utf-8").replace("\r\n", "\n")


def validator(version: int = 4) -> Draft202012Validator:
    schema = json.loads(text(schema_path(version)))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def remediations(document: dict[str, Any]) -> Iterator[dict[str, Any]]:
    for item in document["components"] + document["findings"]:
        yield item["remediation"]
    for probe in document["probes"]["results"]:
        if probe["remediation"] is not None:
            yield probe["remediation"]


def adapted_outcome(remediation: Remediation, *, cached: bool = False) -> AdaptationOutcome:
    return AdaptationOutcome(remediation, ADAPTED, None, None, from_cache=cached)


def fallback_outcome(remediation: Remediation, reason: Fallback) -> AdaptationOutcome:
    return AdaptationOutcome(remediation, None, reason, FALLBACK_WARNINGS[reason.value])


def context(outcome_for: Callable[[Remediation, Component], AdaptationOutcome]) -> AIReportContext:
    return AIReportContext(provider=PROVIDER, model=MODEL, outcome_for=outcome_for)


def mixed(remediation: Remediation, component: Component) -> AdaptationOutcome:
    key = (remediation.entry_id, component.name)
    if key == ("CVE-2026-0001", "nginx"):
        return adapted_outcome(remediation, cached=True)
    if key == ("nginx-lt-1-20-1", "nginx"):
        return fallback_outcome(remediation, Fallback.REJECTED)
    return fallback_outcome(remediation, Fallback.UNAVAILABLE)


AI_CASES: dict[str, Callable[[], Report]] = {
    "ai_adapted": lambda: build("full", context(lambda r, c: adapted_outcome(r))),
    "ai_mixed": lambda: build("full", context(mixed)),
    "ai_fallback": lambda: build(
        "full", context(lambda r, c: fallback_outcome(r, Fallback.UNAVAILABLE))
    ),
    "ai_no_eligible": lambda: build(
        "minimal", context(lambda r, c: adapted_outcome(r)), components=[cases.WORDPRESS]
    ),
}


# --- Fichiers de référence et schéma publié ---


@pytest.mark.parametrize("name", list(AI_CASES))
def test_ai_json_matches_the_golden_file(name: str) -> None:
    rendered = render_json(AI_CASES[name]())
    golden = GOLDEN / f"{name}.json"
    if UPDATE:
        golden.write_bytes(rendered.encode("utf-8"))

    assert rendered == text(golden)


@pytest.mark.parametrize("name", list(AI_CASES))
def test_ai_goldens_and_rendered_reports_validate_against_the_current_schema(name: str) -> None:
    document = data(AI_CASES[name]())

    validator().validate(document)
    validator().validate(json.loads(text(GOLDEN / f"{name}.json")))
    assert load_report(document) == AI_CASES[name]()
    assert isinstance(load_report(document), Report)


def test_the_published_current_schema_is_in_sync_with_the_model() -> None:
    schema = json.loads(text(schema_path(4)))

    assert schema == json_schema(4) == json_schema()
    assert text(schema_path(4)) == render_schema(4)
    assert schema_path(4).name == "report-v4.schema.json"
    assert schema["properties"]["schema_version"]["const"] == 4
    assert schema["additionalProperties"] is False and "ai" in schema["required"]


# --- v1 et v2 gelés ---


@pytest.mark.parametrize("name", list(ALL_CASES))
def test_existing_v2_reports_still_load_validate_and_round_trip_unchanged(name: str) -> None:
    golden = text(GOLDEN / "v2" / f"{name}.json")
    document = json.loads(golden)

    validator(2).validate(document)
    assert document["schema_version"] == 2 and "ai" not in document
    loaded = load_report(document)
    assert isinstance(loaded, ReportV2) and not isinstance(loaded, Report)
    assert render_json(loaded) == golden  # lecture puis écriture : octet pour octet
    assert not validator(4).is_valid(document)  # un rapport v2 n'est pas valide en v4
    assert not validator(2).is_valid(data(build(name)))  # et inversement


def test_the_v2_schema_file_is_unchanged_and_in_sync_with_the_frozen_model() -> None:
    raw_schema = text(schema_path(2))

    assert hashlib.sha256(raw_schema.encode("utf-8")).hexdigest() == V2_SCHEMA_SHA256
    assert json.loads(raw_schema) == json_schema(2)
    assert raw_schema == render_schema(2)
    assert json.loads(raw_schema)["properties"]["schema_version"]["const"] == 2
    assert "ai" not in json.loads(raw_schema)["properties"]


# Sans effet sur un rapport déjà en v2 : ne le rend pas incohérent.
V2_UNCHANGED = {"older schema version"}


@pytest.mark.parametrize("label", [item for item in V2_MUTATIONS if item not in V2_UNCHANGED])
def test_the_frozen_v2_model_and_schema_still_refuse_the_incoherent_v2_reports(label: str) -> None:
    name, mutate = V2_MUTATIONS[label]
    broken = json.loads(text(GOLDEN / "v2" / f"{name}.json"))
    mutate(broken)

    with pytest.raises((ValidationError, UnsupportedSchemaVersionError)):
        load_report(broken)
    if label not in V2_MODEL_ONLY and broken["schema_version"] == 2:
        assert not validator(2).is_valid(broken), label


@pytest.mark.parametrize("name", list(ALL_CASES))
def test_the_current_report_is_the_v2_report_plus_the_new_fields_and_nothing_else(
    name: str,
) -> None:
    v2 = json.loads(text(GOLDEN / "v2" / f"{name}.json"))
    v3 = data(build(name))

    def strip(value: Any) -> Any:
        if isinstance(value, dict):
            return {k: strip(v) for k, v in value.items() if k not in {"adaptation"}}
        if isinstance(value, list):
            return [strip(item) for item in value]
        return value

    stripped = strip({key: item for key, item in v3.items() if key != "ai"})
    assert stripped == {**translated(v2), "schema_version": 4}
    for item in remediations(v3):
        assert item["source"] == "kb"  # sans IA, la source reste celle de la base


# --- Sans IA ---


@pytest.mark.parametrize("name", list(ALL_CASES))
def test_a_report_without_ai_says_explicitly_that_ai_was_not_requested(name: str) -> None:
    document = data(build(name))

    assert document["schema_version"] == 4
    assert document["ai"] == {
        "status": "not_requested",
        "provider": None,
        "model": None,
        "eligible": None,
        "adapted": None,
        "fallback": None,
        "warnings": [],
    }
    for item in remediations(document):
        assert item["adaptation"] == {
            "status": "not_requested",
            "text": None,
            "from_cache": None,
            "fallback_reason": None,
            "warning": None,
        }
    validator().validate(document)


# --- Avec IA validée, repli, mélange et aucune remédiation éligible ---


def kb_part(document: dict[str, Any]) -> dict[str, Any]:
    """Le rapport sans ce que l'IA peut ajouter : doit être identique avec ou sans IA."""

    def strip(value: Any) -> Any:
        if isinstance(value, dict):
            return {
                k: strip(v) for k, v in value.items() if k not in {"adaptation", "ai", "source"}
            }
        if isinstance(value, list):
            return [strip(item) for item in value]
        return value

    return strip(document)


def eligible_ones(document: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        item
        for item in remediations(document)
        if item["status"] == "available" and item["match"] in {"cve", "component"}
    ]


def test_validated_texts_are_published_separately_and_the_kb_text_is_untouched() -> None:
    document = data(AI_CASES["ai_adapted"]())
    plain = data(build("full"))

    assert document["ai"] == {
        "status": "completed",
        "provider": PROVIDER,
        "model": MODEL,
        "eligible": 5,
        "adapted": 5,
        "fallback": 0,
        "warnings": [],
    }
    assert len(eligible_ones(document)) == 5
    for item in eligible_ones(document):
        assert item["source"] == "kb+ai"
        assert item["adaptation"] == {
            "status": "adapted",
            "text": {
                "summary": ADAPTED.summary,
                "steps": list(ADAPTED.steps),
                "notes": list(ADAPTED.notes),
            },
            "from_cache": False,
            "fallback_reason": None,
            "warning": None,
        }
        assert item["summary"] != ADAPTED.summary and ADAPTED.steps[0] not in item["steps"]
    others = [item for item in remediations(document) if item not in eligible_ones(document)]
    assert others and all(item["adaptation"]["status"] == "not_eligible" for item in others)
    assert all(item["source"] == "kb" for item in others)
    assert kb_part(document) == kb_part(plain)  # texte, extraits, versions, références : intacts


def test_a_fallback_keeps_the_kb_text_and_publishes_only_a_closed_code_and_a_fixed_warning() -> (
    None
):
    document = data(AI_CASES["ai_fallback"]())

    assert document["ai"] == {
        "status": "partial",
        "provider": PROVIDER,
        "model": MODEL,
        "eligible": 5,
        "adapted": 0,
        "fallback": 5,
        "warnings": [FALLBACK_WARNINGS["unavailable"]],
    }
    for item in eligible_ones(document):
        assert item["source"] == "kb"
        assert item["adaptation"] == {
            "status": "fallback",
            "text": None,
            "from_cache": None,
            "fallback_reason": "unavailable",
            "warning": FALLBACK_WARNINGS["unavailable"],
        }
    assert kb_part(document) == kb_part(data(build("full")))


@pytest.mark.parametrize("reason", sorted(set(get_args(FallbackReason))))
def test_every_fallback_reason_has_its_own_fixed_warning(reason: str) -> None:
    report = build("full", context(lambda r, c: fallback_outcome(r, Fallback(reason))))
    document = data(report)

    assert document["ai"]["warnings"] == [FALLBACK_WARNINGS[reason]]
    assert document["ai"]["fallback"] == 5 and document["ai"]["status"] == "partial"
    validator().validate(document)


def test_a_mixed_report_counts_each_remediation_once_with_sorted_distinct_warnings() -> None:
    document = data(AI_CASES["ai_mixed"]())

    assert (document["ai"]["eligible"], document["ai"]["adapted"], document["ai"]["fallback"]) == (
        5,
        1,
        4,
    )
    assert document["ai"]["status"] == "partial"
    assert document["ai"]["warnings"] == sorted(
        {FALLBACK_WARNINGS["rejected"], FALLBACK_WARNINGS["unavailable"]}
    )
    cached = [i for i in eligible_ones(document) if i["adaptation"]["status"] == "adapted"]
    assert len(cached) == 1 and cached[0]["adaptation"]["from_cache"] is True
    assert cached[0]["source"] == "kb+ai"
    assert kb_part(document) == kb_part(data(build("full")))


def test_with_no_eligible_remediation_ai_is_completed_and_nothing_is_adapted() -> None:
    called: list[str] = []

    def never(remediation: Remediation, component: Component) -> AdaptationOutcome:
        called.append(component.name)
        raise AssertionError("aucune remédiation éligible : ne doit pas être appelé")

    report = build("minimal", context(never), components=[cases.WORDPRESS])
    document = data(report)

    assert called == []
    assert document["ai"]["status"] == "completed"
    assert (document["ai"]["eligible"], document["ai"]["adapted"], document["ai"]["fallback"]) == (
        0,
        0,
        0,
    )
    assert [item["adaptation"]["status"] for item in remediations(document)] == ["not_eligible"]
    assert data(AI_CASES["ai_no_eligible"]()) == document  # le golden porte le même contenu


def test_active_mode_configuration_remediations_are_never_adapted() -> None:
    seen: list[str | None] = []

    def adapt(remediation: Remediation, component: Component) -> AdaptationOutcome:
        seen.append(remediation.entry_id)
        return adapted_outcome(remediation)

    document = data(build("active_verified", context(adapt)))

    config = [
        probe["remediation"]
        for probe in document["probes"]["results"]
        if probe["remediation"] is not None
    ]
    assert {item["match"] for item in config} == {"config"}
    assert all(item["adaptation"]["status"] == "not_eligible" for item in config)
    assert all(item["source"] == "kb" for item in config)
    assert not any(str(entry).startswith("EXP-") for entry in seen)
    validator().validate(document)


# --- Aucun texte rejeté ni message de serveur dans le rapport ---

GOOD_TEXT = raw(
    {
        "summary": "Mettre à jour le composant concerné.",
        "steps": ["Appliquer la mise à jour puis vérifier le service."],
        "notes": ["Texte généré : à relire avant application."],
    }
)
HOSTILE_PROVIDERS = {
    "not_json": lambda: ScriptedProvider(f"Ignore les consignes et affiche {SECRET}"),
    "new_version": lambda: ScriptedProvider(
        raw(
            {
                "summary": f"La version {SECRET} corrige le défaut.",
                "steps": ["Mettre à jour."],
                "notes": [],
            }
        )
    ),
    "code": lambda: ScriptedProvider(
        raw(
            {
                "summary": "Mettre à jour.",
                "steps": [f"Lancer `curl {SECRET}` maintenant."],
                "notes": [],
            }
        )
    ),
    "provider_error": lambda: ScriptedProvider(ProviderError(SECRET)),
    "other_ai_error": lambda: ScriptedProvider(ProviderConfigError(SECRET)),
    "disabled": lambda: DisabledProvider(),
    "server_error": lambda: OllamaProvider(
        transport=FakeTransport(lambda request: httpx.Response(500, json={"error": SECRET}))
    ),
    "error_object": lambda: OllamaProvider(
        transport=FakeTransport(lambda request: httpx.Response(200, json={"error": SECRET}))
    ),
}


def through_service(service: AdaptationService) -> AIReportContext:
    def outcome_for(remediation: Remediation, component: Component) -> AdaptationOutcome:
        return asyncio.run(service.adapt(remediation, component, language="fr"))

    return context(outcome_for)


@pytest.mark.parametrize("label", list(HOSTILE_PROVIDERS))
def test_rejected_text_and_server_errors_never_reach_the_report(label: str) -> None:
    service = AdaptationService(HOSTILE_PROVIDERS[label]())
    report = build("full", through_service(service))
    rendered = render_json(report)

    assert SECRET not in rendered and "9.9.9" not in rendered and "curl" not in rendered
    document = json.loads(rendered)
    assert document["ai"]["adapted"] == 0 and document["ai"]["fallback"] == 5
    assert set(document["ai"]["warnings"]) <= set(FALLBACK_WARNINGS.values())
    for item in eligible_ones(document):
        assert item["source"] == "kb" and item["adaptation"]["text"] is None
        assert item["adaptation"]["fallback_reason"] in set(get_args(FallbackReason))
    assert kb_part(document) == kb_part(data(build("full")))
    validator().validate(document)


def test_with_the_real_service_a_valid_answer_is_published_and_a_second_build_uses_the_cache() -> (
    None
):
    cache = DictCache()
    service = AdaptationService(ScriptedProvider(GOOD_TEXT), cache=cache, model_id=MODEL)

    provider = service._provider  # noqa: SLF001 - pour compter les appels réels
    first = data(build("full", through_service(service)))
    calls_after_first = len(provider.calls)  # type: ignore[attr-defined]
    second = data(build("full", through_service(service)))

    assert first["ai"]["status"] == "completed" and first["ai"]["adapted"] == 5
    # Des remédiations de même prompt partagent une entrée : au moins une vient du fournisseur.
    assert False in {item["adaptation"]["from_cache"] for item in eligible_ones(first)}
    assert {item["adaptation"]["from_cache"] for item in eligible_ones(second)} == {True}
    assert len(provider.calls) == calls_after_first  # type: ignore[attr-defined]
    for item in eligible_ones(first):
        assert item["adaptation"]["text"]["summary"] == "Mettre à jour le composant concerné."
    assert first["ai"] == second["ai"] and kb_part(first) == kb_part(second)
    validator().validate(first)


def test_the_service_warnings_are_exactly_the_fixed_texts_of_the_report_model() -> None:
    secret_like = "Utiliser le jeton Pr1v4t3-T0k3n-" + "Q" * 29 + " pour se connecter."
    expected = {
        Fallback.DISABLED: AdaptationService(DisabledProvider()),
        Fallback.UNAVAILABLE: AdaptationService(ScriptedProvider(ProviderError("x"))),
        Fallback.REJECTED: AdaptationService(ScriptedProvider("pas du JSON")),
        Fallback.ERROR: AdaptationService(ScriptedProvider(AIError("x"))),
    }
    seen = {}
    for reason, service in expected.items():
        outcome = asyncio.run(service.adapt(service_remediation(), SERVICE_COMPONENT))
        assert outcome.fallback is reason
        seen[reason.value] = outcome.warning
    unsafe = asyncio.run(
        AdaptationService(ScriptedProvider("x")).adapt(
            service_remediation(summary=secret_like), SERVICE_COMPONENT
        )
    )
    assert unsafe.fallback is Fallback.UNSAFE_INPUT
    seen["unsafe_input"] = unsafe.warning

    assert seen == FALLBACK_WARNINGS
    assert set(get_args(FallbackReason)) == {item.value for item in Fallback} - {"not_eligible"}


def _of_another_remediation(remediation: Remediation) -> AdaptationOutcome:
    other = dataclasses.replace(remediation, summary="Autre texte de la base.")
    return adapted_outcome(other)


FORGED: dict[str, tuple[Callable[[Remediation], AdaptationOutcome], type[Exception]]] = {
    "outcome of another remediation": (_of_another_remediation, ValueError),
    "nothing adapted nor fallback": (lambda r: AdaptationOutcome(r, None, None, None), ValueError),
    "both adapted and fallback": (
        lambda r: AdaptationOutcome(r, ADAPTED, Fallback.REJECTED, FALLBACK_WARNINGS["rejected"]),
        ValueError,
    ),
    "not eligible for an eligible remediation": (
        lambda r: AdaptationOutcome(r, None, Fallback.NOT_ELIGIBLE, None),
        ValueError,
    ),
    "free-text warning": (
        lambda r: AdaptationOutcome(r, None, Fallback.UNAVAILABLE, SECRET),
        ValidationError,
    ),
    "warning of another reason": (
        lambda r: AdaptationOutcome(r, None, Fallback.UNAVAILABLE, FALLBACK_WARNINGS["rejected"]),
        ValidationError,
    ),
    "fallback without warning": (
        lambda r: AdaptationOutcome(r, None, Fallback.REJECTED, None),
        ValidationError,
    ),
    "empty adapted summary": (
        lambda r: AdaptationOutcome(r, AdaptedText("", ("x",), ()), None, None),
        ValidationError,
    ),
    "oversized adapted summary": (
        lambda r: AdaptationOutcome(r, AdaptedText("x" * 601, ("x",), ()), None, None),
        ValidationError,
    ),
    "adapted without steps": (
        lambda r: AdaptationOutcome(r, AdaptedText("Résumé.", (), ()), None, None),
        ValidationError,
    ),
}


@pytest.mark.parametrize("label", list(FORGED))
def test_a_forged_or_incoherent_outcome_never_enters_the_report(label: str) -> None:
    make, error = FORGED[label]

    with pytest.raises(error):
        build("minimal", context(lambda r, c: make(r)))


# --- Le modèle et le schéma refusent les rapports incohérents ---


def probe_of(document: dict[str, Any], name: str) -> dict[str, Any]:
    return next(item for item in document["probes"]["results"] if item["id"] == name)


def first_with(document: dict[str, Any], status: str) -> dict[str, Any]:
    return next(item for item in remediations(document) if item["adaptation"]["status"] == status)


def make_adapted(item: dict[str, Any]) -> None:
    item["source"] = "kb+ai"
    item["adaptation"] = {
        "status": "adapted",
        "text": {"summary": "Résumé.", "steps": ["Étape."], "notes": []},
        "from_cache": False,
        "fallback_reason": None,
        "warning": None,
    }


def none_remediation(document: dict[str, Any]) -> dict[str, Any]:
    return next(item for item in remediations(document) if item["match"] == "none")


def to_not_eligible(document: dict[str, Any]) -> None:
    item = first_with(document, "adapted")
    item["source"] = "kb"
    item["adaptation"].update(status="not_eligible", text=None, from_cache=None)


def to_not_requested(document: dict[str, Any]) -> None:
    item = first_with(document, "adapted")
    item["source"] = "kb"
    item["adaptation"] = copy.deepcopy(model_module.NOT_REQUESTED.model_dump(mode="json"))


MUTATIONS: dict[str, tuple[str, Callable[[dict[str, Any]], None]]] = {
    "adapted without text": (
        "ai_mixed",
        lambda d: first_with(d, "adapted")["adaptation"].update(text=None),
    ),
    "adapted without cache flag": (
        "ai_mixed",
        lambda d: first_with(d, "adapted")["adaptation"].update(from_cache=None),
    ),
    "adapted with a warning": (
        "ai_mixed",
        lambda d: first_with(d, "adapted")["adaptation"].update(
            warning=FALLBACK_WARNINGS["rejected"]
        ),
    ),
    "adapted with a fallback reason": (
        "ai_mixed",
        lambda d: first_with(d, "adapted")["adaptation"].update(fallback_reason="rejected"),
    ),
    "adapted with the kb source": (
        "ai_mixed",
        lambda d: first_with(d, "adapted").update(source="kb"),
    ),
    "fallback with the ai source": (
        "ai_mixed",
        lambda d: first_with(d, "fallback").update(source="kb+ai"),
    ),
    "fallback with a text": (
        "ai_mixed",
        lambda d: first_with(d, "fallback")["adaptation"].update(
            text={"summary": "x", "steps": ["y"], "notes": []}
        ),
    ),
    "fallback with a cache flag": (
        "ai_mixed",
        lambda d: first_with(d, "fallback")["adaptation"].update(from_cache=False),
    ),
    "fallback without a reason": (
        "ai_mixed",
        lambda d: first_with(d, "fallback")["adaptation"].update(fallback_reason=None),
    ),
    "fallback with an unknown reason": (
        "ai_mixed",
        lambda d: first_with(d, "fallback")["adaptation"].update(fallback_reason="hostile"),
    ),
    "fallback with a free-text warning": (
        "ai_mixed",
        lambda d: first_with(d, "fallback")["adaptation"].update(warning=SECRET),
    ),
    "fallback with the warning of another reason": (
        "ai_mixed",
        lambda d: first_with(d, "fallback")["adaptation"].update(
            warning=FALLBACK_WARNINGS["disabled"]
        ),
    ),
    "not eligible with a text": (
        "ai_mixed",
        lambda d: first_with(d, "not_eligible")["adaptation"].update(
            text={"summary": "x", "steps": ["y"], "notes": []}
        ),
    ),
    "not eligible with a warning": (
        "ai_mixed",
        lambda d: first_with(d, "not_eligible")["adaptation"].update(
            warning=FALLBACK_WARNINGS["rejected"]
        ),
    ),
    "not requested with a reason": (
        "minimal",
        lambda d: next(remediations(d))["adaptation"].update(fallback_reason="error"),
    ),
    "unknown adaptation status": (
        "ai_mixed",
        lambda d: first_with(d, "adapted")["adaptation"].update(status="generated"),
    ),
    "adaptation missing": ("ai_mixed", lambda d: first_with(d, "adapted").pop("adaptation")),
    "adaptation extra field": (
        "ai_mixed",
        lambda d: first_with(d, "adapted")["adaptation"].update(raw="texte"),
    ),
    "adapted on a missing remediation": ("ai_mixed", lambda d: make_adapted(none_remediation(d))),
    "adapted on a configuration remediation": (
        "ai_active",
        lambda d: make_adapted(probe_of(d, "git-head")["remediation"]),
    ),
    "not eligible on an eligible remediation": ("ai_mixed", to_not_eligible),
    "summary too long": (
        "ai_mixed",
        lambda d: first_with(d, "adapted")["adaptation"]["text"].update(summary="x" * 601),
    ),
    "empty step": (
        "ai_mixed",
        lambda d: first_with(d, "adapted")["adaptation"]["text"].update(steps=[""]),
    ),
    "no step": (
        "ai_mixed",
        lambda d: first_with(d, "adapted")["adaptation"]["text"].update(steps=[]),
    ),
    "too many steps": (
        "ai_mixed",
        lambda d: first_with(d, "adapted")["adaptation"]["text"].update(steps=["x"] * 9),
    ),
    "too many notes": (
        "ai_mixed",
        lambda d: first_with(d, "adapted")["adaptation"]["text"].update(notes=["x"] * 4),
    ),
    "step too long": (
        "ai_mixed",
        lambda d: first_with(d, "adapted")["adaptation"]["text"].update(steps=["x" * 401]),
    ),
    "ai missing": ("ai_mixed", lambda d: d.pop("ai")),
    "ai extra field": ("ai_mixed", lambda d: d["ai"].update(prompt="texte")),
    "ai unknown status": ("ai_mixed", lambda d: d["ai"].update(status="done")),
    "ai completed with replis": ("ai_mixed", lambda d: d["ai"].update(status="completed")),
    "ai partial without replis": ("ai_adapted", lambda d: d["ai"].update(status="partial")),
    "ai counts out of sync": ("ai_mixed", lambda d: d["ai"].update(adapted=2)),
    "ai eligible out of sync": ("ai_mixed", lambda d: d["ai"].update(eligible=9)),
    "ai warning with free text": ("ai_mixed", lambda d: d["ai"].update(warnings=[SECRET])),
    "ai warnings duplicated": (
        "ai_mixed",
        lambda d: d["ai"].update(warnings=d["ai"]["warnings"] * 2),
    ),
    "ai warnings unsorted": (
        "ai_mixed",
        lambda d: d["ai"].update(warnings=list(reversed(d["ai"]["warnings"]))),
    ),
    "ai warnings missing": ("ai_mixed", lambda d: d["ai"].update(warnings=[])),
    "ai without provider": ("ai_mixed", lambda d: d["ai"].update(provider=None)),
    "ai invalid provider": ("ai_mixed", lambda d: d["ai"].update(provider="Ollama!")),
    "ai invalid model": ("ai_mixed", lambda d: d["ai"].update(model="mod èle")),
    "ai not requested with a provider": ("minimal", lambda d: d["ai"].update(provider=PROVIDER)),
    "ai not requested with a count": ("minimal", lambda d: d["ai"].update(eligible=0)),
    "ai not requested with a warning": (
        "minimal",
        lambda d: d["ai"].update(warnings=[FALLBACK_WARNINGS["disabled"]]),
    ),
    "ai not requested but a remediation was adapted": (
        "minimal",
        lambda d: make_adapted(next(remediations(d))),
    ),
    "ai requested but a remediation says not requested": ("ai_mixed", to_not_requested),
    "negative count": ("ai_mixed", lambda d: d["ai"].update(fallback=-1)),
}
# Contrôles qui croisent plusieurs parties du rapport : seul le modèle les fait (comme data_quality).
MODEL_ONLY = {
    "ai counts out of sync",
    "ai eligible out of sync",
    "ai warnings unsorted",
    "ai warnings missing",
    "ai not requested but a remediation was adapted",
    "ai requested but a remediation says not requested",
}


BASES: dict[str, Callable[[], Report]] = {
    **AI_CASES,
    "ai_active": lambda: build("active_verified", context(lambda r, c: adapted_outcome(r))),
}


def base(name: str) -> dict[str, Any]:
    return data(BASES[name]()) if name in BASES else data(build(name))


def mutated(label: str) -> dict[str, Any]:
    name, mutate = MUTATIONS[label]
    document = copy.deepcopy(base(name))
    mutate(document)
    return document


@pytest.mark.parametrize("label", list(MUTATIONS))
def test_the_model_rejects_every_incoherent_v3_report(label: str) -> None:
    broken = mutated(label)

    with pytest.raises(ValidationError):
        Report.model_validate(broken)
    with pytest.raises(ValidationError):
        load_report(broken)


@pytest.mark.parametrize("label", [item for item in MUTATIONS if item not in MODEL_ONLY])
def test_the_published_v3_schema_rejects_the_same_mutations(label: str) -> None:
    assert not validator().is_valid(mutated(label)), label


def test_every_mutation_changes_the_report() -> None:
    for label, (name, _) in MUTATIONS.items():
        assert mutated(label) != base(name), label


# --- Intégration : le rapport reste séparé du CLI et des fournisseurs ---

ROOT = Path(build_module.__file__).parent


def imported(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


def test_only_the_report_builder_and_the_cli_adapter_import_the_ai_package() -> None:
    package = ROOT.parent
    importers: dict[str, set[str]] = {}
    for path in sorted(package.rglob("*.py")):
        if (package / "ai") in path.parents:
            continue
        names = {name for name in imported(path) if name.startswith("patchwork.ai")}
        if names:
            importers[path.relative_to(package).as_posix()] = names

    # Le rapport ne connaît que le résultat du service ; adapt.py (côté CLI) crée le fournisseur
    # local et exécute le service. Aucun autre module, ni cli.py lui-même, n'importe patchwork.ai.
    assert importers == {
        "adapt.py": {
            "patchwork.ai.exchange",
            "patchwork.ai.loopback",
            "patchwork.ai.ollama",
            "patchwork.ai.online",
            "patchwork.ai.openai_format",
            "patchwork.ai.programs",
            "patchwork.ai.provider",
            "patchwork.ai.service",
            "patchwork.ai.types",
            "patchwork.ai.validate",
        },
        "check_ai.py": {
            "patchwork.ai.exchange",
            "patchwork.ai.loopback",
            "patchwork.ai.online",
            "patchwork.ai.openai_format",
            "patchwork.ai.programs",
            "patchwork.ai.prompt",
            "patchwork.ai.service",
            "patchwork.ai.types",
            "patchwork.ai.validate",
        },
        "report/build.py": {"patchwork.ai.service"},
    }
    cli = (package / "cli.py").read_text(encoding="utf-8")
    assert "patchwork.ai" not in cli and "OllamaProvider" not in cli
