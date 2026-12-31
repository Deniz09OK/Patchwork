"""Report schema_version 4, frozen: what it changed after version 3, frozen too.

Version 3 is what 0.5.1 published: ``model_v3``, ``schemas/report-v3.schema.json`` and the reports
of ``tests/fixtures/report/v3/``. None of it changes any more, and the reports it produced stay
readable. Version 4 has the same structure and the same rules; only the number, the listed fixed
texts (``report_translations``), the title and the descriptions of the schema and the validation
messages change. The five fallback warnings are part of the schema: a version refuses the others'.
"""

import ast
import copy
import functools
import hashlib
import inspect
import json
import textwrap
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import BaseModel, ValidationError

from patchwork.report import model_v3, model_v4
from patchwork.report.export import (
    MODELS,
    json_schema,
    load_report,
    render_json,
    render_schema,
    schema_path,
)
from patchwork.report.model_v3 import Report as ReportV3
from patchwork.report.model_v4 import Report
from tests.unit import test_report_v2 as v2_tests
from tests.unit.french_text import looks_french
from tests.unit.report_translations import (
    FALLBACK_TEXTS,
    TRANSLATED_TEXTS,
    replaced,
    texts,
    translated,
    with_fallbacks,
)
from tests.unit.test_report_v3 import MODEL_ONLY, MUTATIONS, base, first_with

GOLDEN = Path(__file__).parent.parent / "fixtures" / "report"
# SHA-256 (text normalized to LF) of the schema published by 0.5.1: it never changes.
V3_SCHEMA_SHA256 = "5b9b74162b01a8df202471ae0929124a6965faae3a766dc339374f724647c0bd"
NAMES = sorted(path.stem for path in (GOLDEN / "v3").glob("*.json"))
FALLBACKS_V5 = {
    english.replace("adaptation", "explanation"): english for english in FALLBACK_TEXTS.values()
}
WITH_FALLBACK = ["ai_fallback", "ai_mixed"]  # the reference reports that hold a fallback warning
FRENCH_FALLBACKS = {english: french for french, english in FALLBACK_TEXTS.items()}


def old_shape(document: dict[str, Any]) -> dict[str, Any]:
    """A current document with what version 4 had: steps and notes of the AI, and its warnings."""
    result = replaced(document, FALLBACKS_V5)
    for item in (*result["components"], *result["findings"], *result["probes"]["results"]):
        found = item["remediation"]
        text_ = ((found or {}).get("adaptation") or {}).get("text")
        if text_ is not None:
            text_.setdefault("steps", ["Étape."])
            text_.setdefault("notes", [])
    return {**result, "schema_version": 4}


def ai_text(document: dict[str, Any]) -> dict[str, Any]:
    return first_with(document, "adapted")["adaptation"]["text"]


# The mutations of the current version that have a meaning in the old ones, and the old fields.
OLD_MUTATIONS = {
    **{key: item for key, item in MUTATIONS.items() if not key.endswith("of the AI")},
    "empty step": ("ai_mixed", lambda d: ai_text(d).update(steps=[""])),
    "no step": ("ai_mixed", lambda d: ai_text(d).update(steps=[])),
    "too many steps": ("ai_mixed", lambda d: ai_text(d).update(steps=["x"] * 9)),
    "too many notes": ("ai_mixed", lambda d: ai_text(d).update(notes=["x"] * 4)),
    "step too long": ("ai_mixed", lambda d: ai_text(d).update(steps=["x" * 401])),
}


def text(path: Path) -> str:
    return path.read_bytes().decode("utf-8").replace("\r\n", "\n")


@functools.cache
def validator(version: int) -> Draft202012Validator:
    # Cached: checking a schema of 54 KB against the metaschema is slow, a validator has no state.
    schema = json.loads(text(schema_path(version)))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def frozen(name: str) -> dict[str, Any]:
    """A version 3 reference report."""
    return json.loads(text(GOLDEN / "v3" / f"{name}.json"))


def reasons(error: ValidationError) -> list[tuple[Any, ...]]:
    """Where and by which kind of rule a report was refused, without the wording."""
    return [(item["loc"], item["type"]) for item in error.errors()]


def differences(first: Any, second: Any, path: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    """The paths at which two JSON documents differ."""
    if isinstance(first, dict) and isinstance(second, dict):
        for key in sorted(set(first) | set(second)):
            if key in first and key in second:
                yield from differences(first[key], second[key], (*path, key))
            else:
                yield (*path, key)
    elif isinstance(first, list) and isinstance(second, list) and len(first) == len(second):
        for index, (item, other) in enumerate(zip(first, second, strict=True)):
            yield from differences(item, other, (*path, index))
    elif first != second:
        yield path


# --- The versions ---------------------------------------------------------------------------


def test_the_versions_3_and_4_stay_readable() -> None:
    assert MODELS[3] is ReportV3 and MODELS[4] is Report


# --- Version 3 is frozen --------------------------------------------------------------------


def test_the_v3_schema_file_is_unchanged_and_in_sync_with_the_frozen_model() -> None:
    raw_schema = text(schema_path(3))

    assert hashlib.sha256(raw_schema.encode("utf-8")).hexdigest() == V3_SCHEMA_SHA256
    assert json.loads(raw_schema) == json_schema(3)
    assert raw_schema == render_schema(3)
    assert json.loads(raw_schema)["properties"]["schema_version"]["const"] == 3
    assert "ai" in json.loads(raw_schema)["properties"]


def test_there_is_a_v3_report_for_each_v4_reference_report() -> None:
    assert len(NAMES) == 11
    assert NAMES == sorted(path.stem for path in (GOLDEN / "v4").glob("*.json"))


@pytest.mark.parametrize("name", NAMES)
def test_existing_v3_reports_still_load_validate_and_round_trip_unchanged(name: str) -> None:
    golden = text(GOLDEN / "v3" / f"{name}.json")
    document = json.loads(golden)

    validator(3).validate(document)
    assert document["schema_version"] == 3
    loaded = load_report(document)
    assert type(loaded) is ReportV3
    assert not isinstance(loaded, Report)
    assert render_json(loaded) == golden  # read then written: byte for byte
    assert not validator(4).is_valid(document)  # a version 3 report is not a version 4 report
    with pytest.raises(ValidationError):
        Report.model_validate(document)


@pytest.mark.parametrize("label", list(OLD_MUTATIONS))
def test_the_frozen_v3_model_and_schema_still_refuse_the_incoherent_v3_reports(label: str) -> None:
    name, mutate = OLD_MUTATIONS[label]
    sound_v4 = old_shape(base(name))
    broken_v4 = copy.deepcopy(sound_v4)
    mutate(broken_v4)
    # A mutation writes the current shape and warnings: back to the old ones.
    broken_v4 = old_shape(broken_v4)
    sound = with_fallbacks({**sound_v4, "schema_version": 3}, FRENCH_FALLBACKS)
    broken = copy.deepcopy(sound)
    mutate(broken)
    broken = {**replaced(old_shape(broken), FRENCH_FALLBACKS), "schema_version": 3}

    # Without the mutation the report is accepted: only the incoherence can be the cause.
    assert type(load_report(sound)) is ReportV3 and validator(3).is_valid(sound)
    with pytest.raises(ValidationError) as old:
        ReportV3.model_validate(broken)
    with pytest.raises(ValidationError) as new:
        Report.model_validate(broken_v4)
    assert reasons(old.value) == reasons(new.value)  # same place, same rule in both versions
    with pytest.raises(ValidationError):
        load_report(broken)
    assert type(load_report(sound_v4)) is Report and validator(4).is_valid(sound_v4)
    if label not in MODEL_ONLY:
        assert not validator(3).is_valid(broken) and not validator(4).is_valid(broken_v4), label


# The older mutations, on the probes, the ownership proof and the data quality: the frozen classes
# of version 3 have their own copy of these rules, no longer shared with the current version.
OLDER = [item for item in v2_tests.MUTATIONS if not item.endswith("schema version")]


@pytest.mark.parametrize("label", OLDER)
def test_both_versions_refuse_the_older_incoherent_reports_for_the_same_reason(label: str) -> None:
    name, mutate = v2_tests.MUTATIONS[label]
    sound = v2_tests.data(name)
    broken = copy.deepcopy(sound)
    mutate(broken)

    refused = []
    for version, reader in ((3, ReportV3), (4, Report)):
        reader.model_validate({**sound, "schema_version": version})
        with pytest.raises(ValidationError) as error:
            reader.model_validate({**broken, "schema_version": version})
        refused.append(reasons(error.value))
        if label not in v2_tests.MODEL_ONLY:
            assert not validator(version).is_valid({**broken, "schema_version": version}), label
    assert refused[0] == refused[1]


# --- Version 4 is version 3 with a new number and English fixed texts ------------------------


@pytest.mark.parametrize("name", NAMES)
def test_the_v4_reference_report_is_the_v3_report_with_number_and_texts_changed(
    name: str,
) -> None:
    v3 = text(GOLDEN / "v3" / f"{name}.json")
    v4 = text(GOLDEN / "v4" / f"{name}.json")

    expected = {
        **with_fallbacks(translated(json.loads(v3)), FALLBACK_TEXTS),
        "schema_version": 4,
    }
    assert v4 == json.dumps(expected, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    assert v4 != v3
    assert json.loads(v4) == expected


def test_every_listed_translation_is_used_by_the_reference_reports() -> None:
    published = set().union(*(texts(frozen(name)) for name in NAMES))

    assert set(TRANSLATED_TEXTS) <= published


@pytest.mark.parametrize("name", [name for name in NAMES if name not in WITH_FALLBACK])
def test_a_v3_report_renumbered_to_4_is_a_valid_v4_report_with_the_same_content(name: str) -> None:
    v3 = json.loads(text(GOLDEN / "v3" / f"{name}.json"))
    v4 = {**v3, "schema_version": 4}

    validator(4).validate(v4)
    loaded = load_report(v4)
    assert type(loaded) is Report
    assert loaded.model_dump(mode="json") == v4
    assert loaded.model_dump(mode="json") == {
        **load_report(v3).model_dump(mode="json"),
        "schema_version": 4,
    }
    assert not validator(3).is_valid(v4)


# --- The fallback warnings: each version has its own fixed texts -----------------------------


def test_the_fixed_texts_of_both_versions_are_exactly_the_listed_ones() -> None:
    assert list(model_v4.FALLBACK_WARNINGS) == list(model_v3.FALLBACK_WARNINGS)
    assert {
        model_v3.FALLBACK_WARNINGS[reason]: english
        for reason, english in model_v4.FALLBACK_WARNINGS.items()
    } == FALLBACK_TEXTS


def test_only_the_listed_reference_reports_hold_a_fallback_warning() -> None:
    assert [name for name in NAMES if frozen(name)["ai"]["warnings"]] == WITH_FALLBACK
    assert [name for name in NAMES if texts(frozen(name)) & set(FALLBACK_TEXTS)] == WITH_FALLBACK


@pytest.mark.parametrize("name", WITH_FALLBACK)
def test_a_v3_report_with_a_fallback_warning_is_not_valid_once_renumbered_to_4(name: str) -> None:
    renumbered = {**frozen(name), "schema_version": 4}

    assert not validator(4).is_valid(renumbered)
    with pytest.raises(ValidationError, match="warning different from the fixed text"):
        load_report(renumbered)
    # The warnings are the only cause: once they are translated, the report is valid.
    repaired = with_fallbacks(renumbered, FALLBACK_TEXTS)
    validator(4).validate(repaired)
    assert type(load_report(repaired)) is Report


@pytest.mark.parametrize("name", WITH_FALLBACK)
def test_version_3_refuses_the_english_warnings(name: str) -> None:
    english = with_fallbacks(frozen(name), FALLBACK_TEXTS)

    assert not validator(3).is_valid(english)
    with pytest.raises(ValidationError, match="avertissement différent du texte fixe"):
        load_report(english)


@pytest.mark.parametrize(("french", "english"), list(FALLBACK_TEXTS.items()))
def test_each_warning_is_accepted_by_its_own_version_only(french: str, english: str) -> None:
    reason = next(key for key, value in model_v4.FALLBACK_WARNINGS.items() if value == english)
    for own, other, module, version in (
        (french, english, model_v3, 3),
        (english, french, model_v4, 4),
    ):
        fields = {
            "status": "fallback", "text": None, "from_cache": None, "fallback_reason": reason,
        }  # fmt: skip
        schema = {**json_schema(version), "$ref": "#/$defs/AdaptationInfo"}
        for key in ("type", "properties", "required", "additionalProperties", "allOf"):
            del schema[key]
        block = Draft202012Validator(schema)

        assert module.AdaptationInfo(**fields, warning=own).warning == own
        assert block.is_valid({**fields, "warning": own})
        with pytest.raises(ValidationError):
            module.AdaptationInfo(**fields, warning=other)
        assert not block.is_valid({**fields, "warning": other})


# --- The same structure and the same rules --------------------------------------------------

DESCRIBED = [
    "AdaptationInfo",
    "AdaptedTextInfo",
    "AiInfo",
    "CvssInfo",
    "DataQuality",
    "EditorialSeverity",
    "OwnershipInfo",
    "ProbeInfo",
    "ProbeQuality",
    "ProbesInfo",
    "RemediationInfo",
]


def test_the_v4_schema_differs_from_the_v3_schema_by_number_and_texts_only() -> None:
    v3, v4 = json_schema(3), json_schema(4)

    described = [("$defs", name, "description") for name in DESCRIBED]
    for path in described:
        for schema in (v3, v4):
            assert isinstance(schema["$defs"][path[1]].pop("description"), str)
    # The exact places of the five fixed texts: one rule per reason, and the list of ``ai``.
    rule = ("$defs", "AdaptationInfo", "allOf", 2, "then", "allOf")
    fixed = [(*rule, i, "then", "properties", "warning", "const") for i in range(5)]
    listed = ("$defs", "AiInfo", "properties", "warnings", "items", "enum")
    assert sorted(differences(v3, v4), key=str) == sorted(
        [
            *fixed,
            *((*listed, index) for index in range(5)),
            ("properties", "schema_version", "const"),
            ("title",),
        ],
        key=str,
    )
    assert (
        v3["properties"]["schema_version"]["const"],
        v4["properties"]["schema_version"]["const"],
    ) == (3, 4)
    assert v3["title"] == "Rapport Patchwork (schema_version 3)"
    assert v4["title"] == "Patchwork report (schema_version 4)"
    # Nothing else: the same blocks, the same required fields, the same rules and constraints.
    enum = v3["$defs"]["AiInfo"]["properties"]["warnings"]["items"]["enum"]
    enum[:] = sorted(FALLBACK_TEXTS[item] for item in enum)
    v4["$defs"]["AiInfo"]["properties"]["warnings"]["items"]["enum"].sort()
    assert replaced(v3["$defs"], FALLBACK_TEXTS) == v4["$defs"]
    assert v3["required"] == v4["required"] and list(v3["properties"]) == list(v4["properties"])
    assert v3["allOf"] == v4["allOf"]


def test_the_v4_schema_is_in_english_and_describes_the_same_blocks() -> None:
    v3, v4 = json_schema(3), json_schema(4)

    for schema in (v3, v4):
        assert [name for name, block in schema["$defs"].items() if "description" in block] == (
            DESCRIBED
        )
    assert [item for item in sorted(texts(v4)) if looks_french(item)] == []
    assert [name for name in DESCRIBED if looks_french(v3["$defs"][name]["description"])]


def test_the_v4_schema_file_is_in_sync_with_the_model() -> None:
    raw_schema = text(schema_path(4))

    assert json.loads(raw_schema) == json_schema(4)
    assert raw_schema == render_schema(4)
    assert json.loads(raw_schema)["properties"]["schema_version"]["const"] == 4


def blocks(annotation: Any) -> Iterator[type[BaseModel]]:
    """The models that an annotation contains, whatever the nesting."""
    if inspect.isclass(annotation) and issubclass(annotation, BaseModel):
        yield annotation
    for item in getattr(annotation, "__args__", ()):
        yield from blocks(item)


def shape(annotation: Any) -> Any:
    """An annotation where a model is replaced by its name: v3 and v4 have distinct classes."""
    if inspect.isclass(annotation) and issubclass(annotation, BaseModel):
        return annotation.__name__
    arguments = getattr(annotation, "__args__", None)
    if not arguments or not any(True for _ in blocks(annotation)):
        return annotation
    return (
        getattr(annotation, "__origin__", type(annotation)),
        tuple(shape(item) for item in arguments),
        getattr(annotation, "__metadata__", ()),
    )


def tree(root: type[BaseModel]) -> dict[str, type[BaseModel]]:
    """Every model reachable from ``root``, by name."""
    found = {root.__name__: root}
    pending = [root]
    while pending:
        for field in pending.pop().model_fields.values():
            for block in blocks(field.annotation):
                if block.__name__ not in found:
                    found[block.__name__] = block
                    pending.append(block)
    return found


V3_TREE, V4_TREE = tree(ReportV3), tree(Report)


def test_both_versions_have_the_same_blocks_and_v4_has_no_block_of_v3() -> None:
    assert sorted(V3_TREE) == sorted(V4_TREE) and len(V4_TREE) >= 25
    assert set(DESCRIBED) < set(V4_TREE)
    for name, block in V4_TREE.items():
        assert block.__module__ != model_v3.__name__, name
        # A block reused from an older version publishes no text at all.
        assert block.__module__ == model_v4.__name__ or block.__doc__ is None, name


@pytest.mark.parametrize("name", sorted(V3_TREE))
def test_each_v4_block_has_the_fields_types_constraints_and_defaults_of_v3(name: str) -> None:
    old, new = V3_TREE[name], V4_TREE[name]

    assert list(new.model_fields) == list(old.model_fields)
    changed = []
    for key, field in new.model_fields.items():
        other = old.model_fields[key]
        # By repr: two equal ``Field(...)`` nested in an annotation are distinct objects.
        if repr(shape(field.annotation)) != repr(shape(other.annotation)):
            changed.append(key)
        for attribute in (
            "metadata", "default", "default_factory", "alias", "validation_alias",
            "serialization_alias", "description", "title", "exclude", "json_schema_extra",
        ):  # fmt: skip
            assert getattr(field, attribute) == getattr(other, attribute), (key, attribute)
        assert field.is_required() == other.is_required(), key
    assert changed == (["schema_version"] if name == "Report" else [])
    assert new.model_config == old.model_config
    assert Report.__doc__ is None  # a docstring would become a description of the schema


class Wording(ast.NodeTransformer):
    """Removes the docstrings and the messages of ``raise ValueError(...)``, nothing else."""

    def __init__(self) -> None:
        self.messages = 0

    def visit(self, node: ast.AST) -> ast.AST:
        self.generic_visit(node)
        if isinstance(node, ast.ClassDef | ast.FunctionDef) and ast.get_docstring(node) is not None:
            node.body = node.body[1:]
        if isinstance(node, ast.Raise):
            assert isinstance(node.exc, ast.Call) and len(node.exc.args) == 1
            node.exc.args = []
            self.messages += 1
        return node


def code(item: Any) -> tuple[str, int]:
    wording = Wording()
    source = ast.parse(textwrap.dedent(inspect.getsource(item)))
    return ast.dump(wording.visit(source)), wording.messages


@pytest.mark.parametrize(
    "name", [*sorted(V3_TREE), "probe_quality", "remediations_of", "ai_info", "_conclusive"]
)
def test_the_validations_of_v4_are_those_of_v3_apart_from_their_wording(name: str) -> None:
    old = V3_TREE.get(name) or getattr(model_v3, name)
    new = V4_TREE.get(name) or getattr(model_v4, name)
    (before, count), (after, same_count) = code(old), code(new)

    if name == "Report":
        before = before.replace("Constant(value=3)", "Constant(value=4)")
    assert after == before and same_count == count
