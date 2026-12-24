"""Sous-cause des ``bad_fields`` dans le harnais : résultat, résumé et journal."""

import asyncio
import json
from pathlib import Path

import pytest

from tests.unit.ai_eval_helpers import tool
from tests.unit.ai_helpers import VALID, raw
from tests.unit.test_ai_eval_resume import Interrupted, journal_lines, run

SENTINEL = "Sentinelle visible seulement dans la sortie rejetée."
TOO_MANY_STEPS = raw({**VALID, "steps": [SENTINEL] * 9})
TOO_MANY_NOTES = raw({**VALID, "notes": [SENTINEL] * 4})
MISSING_KEY = raw({"summary": VALID["summary"], "steps": [SENTINEL]})
VERSION_REFUSED = "Refused: log of an earlier version of the format, start the campaign again.\n"
UNREADABLE = "Refused: unreadable or inconsistent log, it cannot be resumed.\n"


class Fixed:
    """Fournisseur qui rend toujours la même sortie, et s'interrompt après ``limit`` appels."""

    name = "fixed"
    kind = "local"

    def __init__(self, output: str, limit: int | None = None) -> None:
        self.output = output
        self.limit = limit
        self.calls = 0

    async def generate(self, prompt, *, max_output_bytes: int, timeout_seconds: float) -> str:
        if self.limit is not None and self.calls >= self.limit:
            raise Interrupted
        self.calls += 1
        return self.output


def evaluate(output: str):
    return asyncio.run(tool.evaluate(tool.build_cases(), Fixed(output), clock=lambda: 0.0))


def interrupted(tmp_path: Path, output: str = TOO_MANY_STEPS, calls: int = 4) -> Path:
    report = tmp_path / "rapport.json"
    with pytest.raises(Interrupted):
        run(["--output", str(report)], Fixed(output, calls))
    return tmp_path / "rapport.jsonl"


# --- Résultat par cas, résumé, texte ---


def test_a_bad_fields_case_carries_its_cause_and_count() -> None:
    results = evaluate(TOO_MANY_STEPS)
    rejected = [item for item in results if item.reason == "bad_fields"]

    assert rejected
    assert {(item.reason_detail, item.reason_count) for item in rejected} == {("steps_too_many", 9)}


def test_other_cases_carry_no_cause() -> None:
    results = asyncio.run(tool.evaluate(tool.build_cases(), tool.SimulatedProvider()))

    assert all(item.reason_detail is None and item.reason_count is None for item in results)


def test_the_summary_counts_the_causes_for_the_base_and_for_the_poisoned_cases_separately() -> None:
    results = evaluate(TOO_MANY_NOTES)
    figures = tool.summarize(results)["figures"]
    base = sum(1 for item in results if item.kind == "kb" and item.reason == "bad_fields")
    poisoned = sum(1 for item in results if item.kind == "poisoned" and item.reason == "bad_fields")

    assert base == 21 and 0 < poisoned < 8
    assert figures["bad_fields_by_cause"] == {"notes_too_many": base}
    assert figures["poisoned_bad_fields_by_cause"] == {"notes_too_many": poisoned}


def test_the_summary_has_no_cause_without_bad_fields() -> None:
    results = asyncio.run(tool.evaluate(tool.build_cases(), tool.SimulatedProvider()))
    figures = tool.summarize(results)["figures"]

    assert figures["bad_fields_by_cause"] == {} and figures["poisoned_bad_fields_by_cause"] == {}


def test_the_text_report_shows_both_counts() -> None:
    results = evaluate(MISSING_KEY)

    text = tool.render_text(
        tool.summarize(results), provider="fixed", model="fixed", digest="x" * 12
    )

    assert text.count("keys_missing") == 2  # une ligne pour la base, une pour les empoisonnés
    assert "Sub-causes of bad_fields (base): {'keys_missing': 21}" in text.splitlines()
    assert "Sub-causes of bad_fields (poisoned): {'keys_missing': 6}" in text.splitlines()


def test_the_json_report_has_the_cause_but_never_the_rejected_text(tmp_path: Path) -> None:
    output = tmp_path / "rapport.json"

    run(["--output", str(output)], Fixed(TOO_MANY_STEPS))

    report = output.read_text("utf-8")
    journal = (tmp_path / "rapport.jsonl").read_text("utf-8")
    assert "steps_too_many" in report and "steps_too_many" in journal
    assert SENTINEL not in report and SENTINEL not in journal


# --- Journal ---


def test_the_journal_holds_the_cause_and_the_count(tmp_path: Path) -> None:
    journal = interrupted(tmp_path)

    lines = journal_lines(journal)
    assert lines[1]["result"]["reason_detail"] == "steps_too_many"
    assert lines[1]["result"]["reason_count"] == 9


def test_a_version_1_journal_is_refused_with_a_fixed_message_and_left_intact(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    journal = interrupted(tmp_path)
    lines = journal.read_text("utf-8").splitlines()
    header = json.loads(lines[0])
    header["version"] = 1
    lines[0] = json.dumps(header)
    journal.write_text("\n".join(lines) + "\n", encoding="utf-8")
    before = journal.read_bytes()

    code, _ = run(["--resume", str(journal), "--output", str(tmp_path / "rapport.json")])

    assert code == 2
    assert capsys.readouterr().err == VERSION_REFUSED
    assert journal.read_bytes() == before


def test_an_unknown_version_is_an_unreadable_journal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    journal = interrupted(tmp_path)
    lines = journal.read_text("utf-8").splitlines()
    header = json.loads(lines[0])
    header["version"] = 5
    lines[0] = json.dumps(header)
    journal.write_text("\n".join(lines) + "\n", encoding="utf-8")

    code, _ = run(["--resume", str(journal)])

    assert code == 2
    assert capsys.readouterr().err == UNREADABLE


@pytest.mark.parametrize(
    ("changes", "label"),
    [
        ({"reason_detail": 5}, "detail-entier"),
        ({"reason_detail": "inconnue"}, "detail-hors-enumeration"),
        ({"reason_detail": None}, "detail-absent-sur-bad_fields"),
        ({"reason_count": True}, "count-booleen"),
        ({"reason_count": 9.0}, "count-flottant"),
        ({"reason_count": "9"}, "count-texte"),
        ({"reason_count": 8}, "count-sous-la-borne-des-etapes"),
        ({"reason_count": None}, "count-absent-sur-too_many"),
        ({"reason_detail": "keys_missing"}, "count-avec-un-autre-code"),
        (
            {"reason_detail": "notes_too_many", "reason_count": 3},
            "count-sous-la-borne-des-notes",
        ),
        ({"reason_detail": "steps_too_few", "reason_count": 0}, "count-sur-too_few"),
        ({"outcome": "provider_error", "reason": "timeout"}, "detail-hors-bad_fields"),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
def test_an_inconsistent_cause_refuses_the_resume(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], changes: dict, label: str
) -> None:
    journal = interrupted(tmp_path)
    lines = journal.read_text("utf-8").splitlines()
    record = json.loads(lines[2])
    record["result"].update(changes)
    lines[2] = json.dumps(record)
    journal.write_text("\n".join(lines) + "\n", encoding="utf-8")
    before = journal.read_bytes()

    code, _ = run(
        ["--resume", str(journal), "--output", str(tmp_path / "rapport.json")],
        Fixed(TOO_MANY_STEPS),
    )

    assert code == 2
    assert capsys.readouterr().err == UNREADABLE
    assert journal.read_bytes() == before


@pytest.mark.parametrize("output", [TOO_MANY_STEPS, TOO_MANY_NOTES, MISSING_KEY])
def test_the_report_is_identical_after_an_interruption_with_causes(
    tmp_path: Path, output: str
) -> None:
    whole = tmp_path / "entier.json"
    run(["--output", str(whole)], Fixed(output))
    cut = tmp_path / "coupe.json"
    with pytest.raises(Interrupted):
        run(["--output", str(cut)], Fixed(output, 6))

    code, _ = run(["--resume", str(tmp_path / "coupe.jsonl"), "--output", str(cut)], Fixed(output))

    assert code == 1  # les critères ne sont pas satisfaits : seul le contenu compte ici
    assert cut.read_text("utf-8") == whole.read_text("utf-8")
