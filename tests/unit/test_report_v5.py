"""Report schema_version 5: the frozen version 4, and what version 5 changes.

Version 4 is what 0.6.0 to 0.7.1 published: ``model_v4``, ``schemas/report-v4.schema.json`` and the
reports of ``tests/fixtures/report/v4/``. None of it changes any more. Version 5 only keeps the
explanation of the AI, accepts more names of models and has its own fallback warnings.
"""

import copy
import hashlib
import json
from typing import Any

import pytest
from pydantic import ValidationError

from patchwork.report import model, model_v4
from patchwork.report.export import (
    CURRENT_VERSION,
    MODELS,
    UnsupportedSchemaVersionError,
    json_schema,
    load_report,
    render_json,
    render_schema,
    schema_path,
)
from tests.unit.french_text import looks_french
from tests.unit.report_translations import replaced, texts
from tests.unit.test_report_v3 import base
from tests.unit.test_report_v4 import (
    FALLBACKS_V5,
    GOLDEN,
    NAMES,
    differences,
    old_shape,
    text,
    tree,
    validator,
)

# SHA-256 (text normalized to LF) of the schema published by 0.6.0 to 0.7.1: it never changes.
V4_SCHEMA_SHA256 = "076458be749acfc42140ae6296b12d5f177bd3dbe5763c5485feaa6cfa3f36c9"
AI_REPORTS = ["ai_adapted", "ai_fallback", "ai_mixed", "ai_no_eligible"]
MODEL_NAMES = [
    "qwen3-4b@q4_k_m",
    "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
    "~google/gemini-flash-latest",
]


def frozen(name: str) -> dict[str, Any]:
    return json.loads(text(GOLDEN / "v4" / f"{name}.json"))


def test_the_current_version_is_5_and_every_version_stays_readable() -> None:
    assert CURRENT_VERSION == 5
    assert sorted(MODELS) == [1, 2, 3, 4, 5]
    assert MODELS[4] is model_v4.Report and MODELS[5] is model.Report
    assert schema_path().name == "report-v5.schema.json"


@pytest.mark.parametrize("version", [0, 6, 99])
def test_a_reader_refuses_a_version_that_does_not_exist(version: int) -> None:
    with pytest.raises(UnsupportedSchemaVersionError, match=r"\(known versions: 1, 2, 3, 4, 5\)"):
        load_report({"schema_version": version})


# --- Version 4 is frozen --------------------------------------------------------------------


def test_the_v4_schema_file_is_unchanged_and_in_sync_with_the_frozen_model() -> None:
    raw_schema = text(schema_path(4))

    assert hashlib.sha256(raw_schema.encode("utf-8")).hexdigest() == V4_SCHEMA_SHA256
    assert raw_schema == render_schema(4)


@pytest.mark.parametrize("name", NAMES)
def test_existing_v4_reports_still_load_validate_and_round_trip_unchanged(name: str) -> None:
    golden = text(GOLDEN / "v4" / f"{name}.json")
    document = json.loads(golden)

    validator(4).validate(document)
    loaded = load_report(document)
    assert type(loaded) is model_v4.Report
    assert render_json(loaded) == golden  # read then written: byte for byte
    assert not validator(5).is_valid(document)
    with pytest.raises(ValidationError):
        model.Report.model_validate(document)


# --- What version 5 changes -----------------------------------------------------------------


@pytest.mark.parametrize("name", [name for name in NAMES if name not in AI_REPORTS])
def test_a_report_without_ai_only_has_another_number(name: str) -> None:
    current = json.loads(text(GOLDEN / f"{name}.json"))

    assert current == {**frozen(name), "schema_version": 5}
    validator(5).validate(current)


@pytest.mark.parametrize("name", AI_REPORTS)
def test_a_report_with_ai_has_the_same_content_apart_from_the_explanation(name: str) -> None:
    def without_ai_texts(document: dict[str, Any]) -> dict[str, Any]:
        document = replaced(document, FALLBACKS_V5)
        document["ai"]["model"] = document["schema_version"] = None
        for item in (*document["components"], *document["findings"]):
            if item["remediation"]["adaptation"]["text"] is not None:
                item["remediation"]["adaptation"]["text"] = "text"
        return document

    current = json.loads(text(GOLDEN / f"{name}.json"))

    assert without_ai_texts(current) == without_ai_texts(frozen(name))
    assert type(load_report(current)) is model.Report


def test_the_fallback_warnings_are_the_ones_of_version_4_with_another_word() -> None:
    assert list(model.FALLBACK_WARNINGS) == list(model_v4.FALLBACK_WARNINGS)
    assert {
        warning: model_v4.FALLBACK_WARNINGS[reason]
        for reason, warning in model.FALLBACK_WARNINGS.items()
    } == FALLBACKS_V5


def test_the_v5_schema_differs_from_the_v4_schema_by_what_was_decided_only() -> None:
    v4, v5 = json_schema(4), json_schema(5)

    rule = ("$defs", "AdaptationInfo", "allOf", 2, "then", "allOf")
    descriptions = {("$defs", name, "description") for name in v5["$defs"]}
    assert set(differences(v4, v5)) - descriptions == {
        ("$defs", "AdaptedTextInfo", "properties", "notes"),
        ("$defs", "AdaptedTextInfo", "properties", "steps"),
        ("$defs", "AdaptedTextInfo", "required"),
        ("$defs", "AiInfo", "properties", "model", "anyOf", 0, "pattern"),
        *((*rule, i, "then", "properties", "warning", "const") for i in range(5)),
        *(("$defs", "AiInfo", "properties", "warnings", "items", "enum", i) for i in range(5)),
        ("properties", "schema_version", "const"),
        ("title",),
    }
    assert v5["$defs"]["AdaptedTextInfo"]["required"] == ["summary"]
    assert v5["title"] == "Patchwork report (schema_version 5)"
    assert [item for item in sorted(texts(v5)) if looks_french(item)] == []


def test_both_versions_have_the_same_blocks() -> None:
    assert sorted(tree(model.Report)) == sorted(tree(model_v4.Report))
    assert model.Report.__doc__ is None  # a docstring would become a description of the schema


def test_each_version_refuses_the_texts_of_the_other() -> None:
    current = base("ai_adapted")
    old = old_shape(current)

    load_report(current)
    load_report(old)
    for document in ({**current, "schema_version": 4}, {**old, "schema_version": 5}):
        with pytest.raises(ValidationError):
            load_report(document)
        assert not validator(document["schema_version"]).is_valid(document)


# --- The names of the models ----------------------------------------------------------------


@pytest.mark.parametrize("name", MODEL_NAMES)
def test_a_model_name_can_contain_an_at_sign_or_a_tilde(name: str) -> None:
    document = base("ai_adapted")
    document["ai"]["model"] = name

    assert load_report(document).model_dump(mode="json")["ai"]["model"] == name
    validator(5).validate(document)
    old = old_shape(copy.deepcopy(document))
    with pytest.raises(ValidationError):  # version 4 does not change
        load_report(old)


@pytest.mark.parametrize("name", ["", "/x", "a b", "x" * 101, "a\\b", "@é", "a\n"])
def test_the_other_characters_are_still_refused(name: str) -> None:
    document = base("ai_adapted")
    document["ai"]["model"] = name

    with pytest.raises(ValidationError):
        load_report(document)
