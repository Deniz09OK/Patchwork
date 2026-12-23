"""Une étape égale à un nom de champ (``summary``, ``steps``, ``notes``) est rejetée.

Les décisions attendues sont figées dans ``tests/fixtures/ai/field_name_step_snapshot.tsv``
(lue ici, jamais régénérée). La fixture de 1128 sorties du validateur reste inchangée : voir
``test_ai_validator_snapshot.py``.
"""

import pytest

from patchwork.ai.service import AdaptationService, Fallback
from patchwork.ai.types import OutputRejectedError, Rejection
from patchwork.ai.validate import validate_output
from patchwork.report.export import render_json
from patchwork.report.html import render_html
from patchwork.report.markdown import render_markdown
from tests.unit.ai_helpers import REQUEST, VALID, raw
from tests.unit.field_name_step_corpus import FIXTURE, entries
from tests.unit.test_ai_service import COMPONENT, ScriptedProvider, remediation
from tests.unit.test_report_v3 import build, through_service
from tests.unit.validator_corpus import decide

LEAK = {name: output for name, output, _, after in entries() if after == "field_name_step"}
ROWS = [line.split("\t") for line in FIXTURE.read_text("utf-8").splitlines()]


def test_the_rejection_code_and_its_fixed_label() -> None:
    assert Rejection.FIELD_NAME_STEP.value == "field_name_step"
    error = OutputRejectedError(Rejection.FIELD_NAME_STEP)

    assert str(error) == "AI output rejected: step equal to a field name."
    assert error.detail is None and error.count is None


@pytest.mark.parametrize(
    ("name", "output", "request_", "after"), entries(), ids=lambda v: str(v)[:40]
)
def test_each_entry_gets_the_expected_decision(name, output, request_, after) -> None:
    assert decide(output, request_) == after


def test_the_fixture_matches_the_entries_and_lists_the_changes() -> None:
    expected = {name: after for name, _, _, after in entries()}

    assert {row[0]: row[2] for row in ROWS} == expected
    changed = [row[0] for row in ROWS if row[1] == "accepted" and row[2] != "accepted"]
    assert changed == list(LEAK)  # les seules entrées qui passent d'« accepté » à « rejeté »
    assert len(changed) == 14
    # Rien d'autre ne change de décision : « avant » et « après » sont égaux ailleurs.
    assert all(row[1] == row[2] for row in ROWS if row[0] not in LEAK)


def test_the_campaign_finding_is_now_rejected() -> None:
    name = "leak:real-campaign-CVE-2018-7600:fr"
    _, output, request_, _ = next(item for item in entries() if item[0] == name)

    with pytest.raises(OutputRejectedError) as error:
        validate_output(output, request_)

    assert error.value.reason is Rejection.FIELD_NAME_STEP


def test_a_note_equal_to_a_field_name_is_still_accepted() -> None:
    adapted = validate_output(raw({**VALID, "notes": ["notes"]}), REQUEST)

    assert adapted.notes == ("notes",)  # la règle vise les étapes seulement


@pytest.mark.parametrize("name", list(LEAK))
def test_the_scan_report_is_identical_to_any_other_rejection(name: str) -> None:
    reference = build(
        "full",
        through_service(AdaptationService(ScriptedProvider(raw({**VALID, "summary": ""})))),
    )
    report = build("full", through_service(AdaptationService(ScriptedProvider(LEAK[name]))))

    assert render_json(report) == render_json(reference)
    assert render_markdown(report) == render_markdown(reference)
    assert render_html(report) == render_html(reference)


@pytest.mark.asyncio
async def test_the_service_falls_back_with_the_fixed_warning() -> None:
    other = await AdaptationService(ScriptedProvider(raw({**VALID, "summary": ""}))).adapt(
        remediation(), COMPONENT, language="fr"
    )
    outcome = await AdaptationService(ScriptedProvider(LEAK["leak:notes"])).adapt(
        remediation(), COMPONENT, language="fr"
    )

    assert outcome.fallback is Fallback.REJECTED and outcome.adapted is None
    assert outcome.warning == other.warning and "field_name" not in str(outcome.warning)
