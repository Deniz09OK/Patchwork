"""Report schema_version 4: the frozen version 3, and what version 4 changes.

Version 3 is what 0.5.1 published: ``model_v3``, ``schemas/report-v3.schema.json`` and the reports
of ``tests/fixtures/report/v3/``. None of it changes any more, and the reports it produced stay
readable. Version 4 is version 3 with a new number, the listed fixed texts translated to English
(``report_translations``) and the title of the schema: the same structure and the same rules.
"""

import copy
import functools
import hashlib
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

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
from patchwork.report.model import Report
from patchwork.report.model_v3 import Report as ReportV3
from tests.unit.report_translations import TRANSLATED_TEXTS, texts, translated
from tests.unit.test_report_v3 import MODEL_ONLY, MUTATIONS, mutated

GOLDEN = Path(__file__).parent.parent / "fixtures" / "report"
# SHA-256 (text normalized to LF) of the schema published by 0.5.1: it never changes.
V3_SCHEMA_SHA256 = "5b9b74162b01a8df202471ae0929124a6965faae3a766dc339374f724647c0bd"
NAMES = sorted(path.stem for path in (GOLDEN / "v3").glob("*.json"))


def text(path: Path) -> str:
    return path.read_bytes().decode("utf-8").replace("\r\n", "\n")


@functools.cache
def validator(version: int) -> Draft202012Validator:
    # Cached: checking a schema of 54 KB against the metaschema is slow, a validator has no state.
    schema = json.loads(text(schema_path(version)))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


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


def test_the_current_version_is_4_and_every_version_stays_readable() -> None:
    assert CURRENT_VERSION == 4
    assert sorted(MODELS) == [1, 2, 3, 4]
    assert MODELS[3] is ReportV3 and MODELS[4] is Report
    assert schema_path().name == "report-v4.schema.json"
    assert [schema_path(version).name for version in (1, 2, 3, 4)] == [
        f"report-v{version}.schema.json" for version in (1, 2, 3, 4)
    ]


@pytest.mark.parametrize("version", [0, 5, 99])
def test_a_reader_refuses_a_version_that_does_not_exist(version: int) -> None:
    with pytest.raises(UnsupportedSchemaVersionError, match=r"\(known versions: 1, 2, 3, 4\)"):
        load_report({"schema_version": version})


# --- Version 3 is frozen --------------------------------------------------------------------


def test_the_v3_schema_file_is_unchanged_and_in_sync_with_the_frozen_model() -> None:
    raw_schema = text(schema_path(3))

    assert hashlib.sha256(raw_schema.encode("utf-8")).hexdigest() == V3_SCHEMA_SHA256
    assert json.loads(raw_schema) == json_schema(3)
    assert raw_schema == render_schema(3)
    assert json.loads(raw_schema)["properties"]["schema_version"]["const"] == 3
    assert "ai" in json.loads(raw_schema)["properties"]


def test_there_is_a_v3_report_for_each_current_reference_report() -> None:
    assert len(NAMES) == 11
    assert NAMES == sorted(path.stem for path in GOLDEN.glob("*.json"))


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


@pytest.mark.parametrize("label", list(MUTATIONS))
def test_the_frozen_v3_model_and_schema_still_refuse_the_incoherent_v3_reports(label: str) -> None:
    broken = copy.deepcopy(mutated(label))
    broken["schema_version"] = 3

    with pytest.raises(ValidationError):
        ReportV3.model_validate(broken)
    with pytest.raises(ValidationError):
        load_report(broken)
    if label not in MODEL_ONLY:
        assert not validator(3).is_valid(broken), label


# --- Version 4 is version 3 with a new number and English fixed texts ------------------------


@pytest.mark.parametrize("name", NAMES)
def test_the_current_reference_report_is_the_v3_report_with_number_and_texts_changed(
    name: str,
) -> None:
    v3 = text(GOLDEN / "v3" / f"{name}.json")
    v4 = text(GOLDEN / f"{name}.json")

    expected = {**translated(json.loads(v3)), "schema_version": 4}
    assert v4 == json.dumps(expected, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    assert v4 != v3
    assert json.loads(v4) == expected


def test_every_listed_translation_is_used_by_the_reference_reports() -> None:
    frozen = set().union(*(texts(json.loads(text(GOLDEN / "v3" / f"{n}.json"))) for n in NAMES))

    assert set(TRANSLATED_TEXTS) <= frozen


@pytest.mark.parametrize("name", NAMES)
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


def test_the_v4_schema_differs_from_the_v3_schema_by_number_and_title_only() -> None:
    v3, v4 = json_schema(3), json_schema(4)

    assert sorted(differences(v3, v4)) == [("properties", "schema_version", "const"), ("title",)]
    assert (
        v3["properties"]["schema_version"]["const"],
        v4["properties"]["schema_version"]["const"],
    ) == (3, 4)
    assert v3["title"] == "Rapport Patchwork (schema_version 3)"
    assert v4["title"] == "Patchwork report (schema_version 4)"
    # Nothing else: the same blocks, the same required fields, the same rules and constraints.
    assert v3["$defs"] == v4["$defs"]
    assert v3["required"] == v4["required"] and list(v3["properties"]) == list(v4["properties"])
    assert v3["allOf"] == v4["allOf"]


def test_the_v4_schema_file_is_in_sync_with_the_model() -> None:
    raw_schema = text(schema_path(4))

    assert json.loads(raw_schema) == json_schema(4) == json_schema()
    assert raw_schema == render_schema(4)
    assert json.loads(raw_schema)["properties"]["schema_version"]["const"] == 4


def test_the_v4_model_differs_from_the_v3_model_by_the_number_only() -> None:
    assert list(Report.model_fields) == list(ReportV3.model_fields)
    changed = [
        name
        for name, field in Report.model_fields.items()
        if field.annotation != ReportV3.model_fields[name].annotation
    ]
    assert changed == ["schema_version"]
    assert Report.model_config == ReportV3.model_config
    assert Report.__doc__ is None  # a docstring would become a description of the schema
