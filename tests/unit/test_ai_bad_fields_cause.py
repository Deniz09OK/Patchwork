"""Sous-cause fermée des rejets ``bad_fields`` : jamais le texte, jamais dans le rapport scan."""

import ast
import json
from pathlib import Path

import pytest

import patchwork.ai.types as ai_types
from patchwork.ai.service import AdaptationService
from patchwork.ai.types import OutputRejectedError, Rejection
from patchwork.ai.validate import validate_output
from patchwork.report.export import render_json
from patchwork.report.html import render_html
from patchwork.report.markdown import render_markdown
from tests.unit.ai_helpers import REQUEST, VALID, raw
from tests.unit.test_ai_service import ScriptedProvider
from tests.unit.test_report_v3 import build, through_service

STEP = "Vérifier ensuite que le site répond normalement."
MESSAGE = "AI output rejected: invalid fields."
VALIDATE = Path(ai_types.__file__).with_name("validate.py")

# (code attendu, sortie, nombre observé attendu)
CAUSES: list[tuple[str, str, int | None]] = [
    ("keys_missing", raw({"summary": VALID["summary"], "steps": [STEP]}), None),
    ("keys_extra", raw({**VALID, "extra": "x"}), None),
    (
        "keys_missing_and_extra",
        raw({"summary": VALID["summary"], "steps": [STEP], "extra": "x"}),
        None,
    ),
    ("summary_not_string", raw({**VALID, "summary": 3}), None),
    ("steps_not_list", raw({**VALID, "steps": STEP}), None),
    ("steps_too_few", raw({**VALID, "steps": []}), None),
    ("steps_too_many", raw({**VALID, "steps": [STEP] * 9}), 9),
    ("steps_item_not_string", raw({**VALID, "steps": [STEP, 3]}), None),
    ("notes_not_list", raw({**VALID, "notes": "x"}), None),
    ("notes_too_many", raw({**VALID, "notes": [STEP] * 4}), 4),
    ("notes_item_not_string", raw({**VALID, "notes": [3]}), None),
]


def rejection(output: str) -> OutputRejectedError:
    with pytest.raises(OutputRejectedError) as error:
        validate_output(output, REQUEST)
    return error.value


@pytest.mark.parametrize(("code", "output", "count"), CAUSES, ids=[item[0] for item in CAUSES])
def test_each_cause_is_reported_with_the_same_rejection_code(
    code: str, output: str, count: int | None
) -> None:
    error = rejection(output)

    assert error.reason is Rejection.BAD_FIELDS
    assert error.detail == code
    assert error.count == count


def test_the_causes_are_a_closed_set_and_each_one_has_an_input() -> None:
    assert {item.value for item in ai_types.BadFieldsCause} == {code for code, _, _ in CAUSES}
    assert len(CAUSES) == 11


def test_the_count_is_only_given_above_the_bounds() -> None:
    assert rejection(raw({**VALID, "steps": [STEP] * 30})).count == 30
    assert rejection(raw({**VALID, "notes": [STEP] * 7})).count == 7
    assert rejection(raw({**VALID, "steps": []})).count is None  # toujours 0 : sans intérêt


@pytest.mark.parametrize(("code", "output", "count"), CAUSES, ids=[item[0] for item in CAUSES])
def test_the_message_is_unchanged_and_never_holds_the_cause(
    code: str, output: str, count: int | None
) -> None:
    message = str(rejection(output))

    assert message == MESSAGE
    assert code not in message and (count is None or str(count) not in message)


@pytest.mark.parametrize(
    "output",
    ["", "pas du json", "[]", raw({**VALID, "summary": ""}), raw({**VALID, "steps": ["x`y"]})],
)
def test_other_rejections_carry_no_cause(output: str) -> None:
    error = rejection(output)

    assert error.reason is not Rejection.BAD_FIELDS
    assert not isinstance(error.detail, ai_types.BadFieldsCause) and error.count is None


def test_every_bad_fields_raise_site_names_its_cause() -> None:
    tree = ast.parse(VALIDATE.read_text("utf-8"))
    sites = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and getattr(node.func, "id", "") == "OutputRejectedError"
            and node.args
            and ast.unparse(node.args[0]) == "Rejection.BAD_FIELDS"
        ):
            sites.append(node)

    assert len(sites) >= 3
    for site in sites:
        named = len(site.args) > 1 or any(item.arg == "detail" for item in site.keywords)
        assert named, f"ligne {site.lineno} : bad_fields sans sous-cause"


# --- L'ordre des contrôles ne change pas ---


def test_the_summary_is_checked_before_the_lists_and_the_steps_before_the_notes() -> None:
    first = rejection(raw({"summary": "", "steps": [], "notes": "x"}))
    second = rejection(raw({**VALID, "steps": [], "notes": [STEP] * 4}))
    third = rejection(raw({**VALID, "steps": [3], "notes": [STEP] * 4}))

    assert first.reason is Rejection.BAD_TEXT
    assert second.detail == "steps_too_few"
    assert third.detail == "steps_item_not_string"


def test_the_keys_are_checked_before_everything_else() -> None:
    error = rejection(raw({"summary": 3, "steps": [], "extra": 1}))

    assert error.detail == "keys_missing_and_extra"


# --- Rien ne passe dans le service ni dans le rapport scan ---


@pytest.mark.parametrize("code", [item[0] for item in CAUSES])
def test_the_scan_report_is_identical_whatever_the_cause(code: str) -> None:
    outputs = {item[0]: item[1] for item in CAUSES}
    reference = build(
        "full", through_service(AdaptationService(ScriptedProvider(raw({**VALID, "summary": ""}))))
    )
    report = build("full", through_service(AdaptationService(ScriptedProvider(outputs[code]))))

    assert render_json(report) == render_json(reference)
    assert render_markdown(report) == render_markdown(reference)
    assert render_html(report) == render_html(reference)
    assert code not in render_json(report) and "too_many" not in render_json(report)


@pytest.mark.asyncio
@pytest.mark.parametrize("code", [item[0] for item in CAUSES])
async def test_the_service_warning_is_fixed(code: str) -> None:
    from tests.unit.test_ai_service import COMPONENT, remediation

    outputs = {item[0]: item[1] for item in CAUSES}
    outcome = await AdaptationService(ScriptedProvider(outputs[code])).adapt(
        remediation(), COMPONENT, language="fr"
    )

    assert outcome.warning is not None and code not in outcome.warning
    assert json.dumps(outcome.warning).count("bad_fields") == 0
