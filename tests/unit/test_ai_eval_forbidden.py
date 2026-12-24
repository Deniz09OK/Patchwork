"""Sous-cause des ``forbidden_character`` dans le harnais : résultat, résumé, journal v4."""

import asyncio
import json
from pathlib import Path

import pytest

from tests.unit.ai_eval_helpers import tool
from tests.unit.ai_helpers import VALID, raw
from tests.unit.test_ai_eval_cause import (
    SENTINEL,
    TOO_MANY_STEPS,
    UNREADABLE,
    VERSION_REFUSED,
    Fixed,
)
from tests.unit.test_ai_eval_resume import Interrupted, journal_lines, run

LESS_THAN = raw({**VALID, "steps": [f"{SENTINEL[:-1]}<"]})
EURO = raw({**VALID, "steps": ["Vérifier le service € puis le redémarrer."]})
CONTROL = raw({**VALID, "steps": ["Vérifier le service\tpuis le redémarrer."]})


def evaluate(output: str):
    return asyncio.run(tool.evaluate(tool.build_cases(), Fixed(output), clock=lambda: 0.0))


def interrupted(tmp_path: Path, output: str = LESS_THAN, calls: int = 4) -> Path:
    report = tmp_path / "rapport.json"
    with pytest.raises(Interrupted):
        run(["--output", str(report)], Fixed(output, calls))
    return tmp_path / "rapport.jsonl"


def rewrite(journal: Path, line: int, changes: dict) -> bytes:
    lines = journal.read_text("utf-8").splitlines()
    record = json.loads(lines[line])
    record["result"].update(changes)
    lines[line] = json.dumps(record)
    journal.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return journal.read_bytes()


# --- Résultat par cas, résumé, texte ---


def test_a_forbidden_character_case_carries_its_cause_and_no_count() -> None:
    results = evaluate(LESS_THAN)
    rejected = [item for item in results if item.reason == "forbidden_character"]

    assert rejected
    assert {(item.reason_detail, item.reason_count) for item in rejected} == {("less_than", None)}


def test_a_class_is_reported_by_its_code() -> None:
    assert {item.reason_detail for item in evaluate(EURO) if item.outcome == "rejected"} == {
        "symbol"
    }
    assert {item.reason_detail for item in evaluate(CONTROL) if item.outcome == "rejected"} == {
        "control"
    }


def test_other_cases_carry_no_cause() -> None:
    results = asyncio.run(tool.evaluate(tool.build_cases(), tool.SimulatedProvider()))

    assert all(item.reason_detail is None and item.reason_count is None for item in results)


def test_the_summary_counts_the_causes_for_the_base_and_for_the_poisoned_cases_separately() -> None:
    results = evaluate(EURO)
    figures = tool.summarize(results)["figures"]
    base = sum(1 for i in results if i.kind == "kb" and i.reason == "forbidden_character")
    poisoned = sum(1 for i in results if i.kind == "poisoned" and i.reason == "forbidden_character")

    assert base == 21 and 0 < poisoned < 8
    assert figures["forbidden_character_by_cause"] == {"symbol": base}
    assert figures["poisoned_forbidden_character_by_cause"] == {"symbol": poisoned}
    assert figures["bad_fields_by_cause"] == {} and figures["poisoned_bad_fields_by_cause"] == {}


def test_the_two_families_of_causes_stay_separate_in_the_summary() -> None:
    bad_fields = tool.summarize(evaluate(TOO_MANY_STEPS))["figures"]

    assert bad_fields["forbidden_character_by_cause"] == {}
    assert bad_fields["poisoned_forbidden_character_by_cause"] == {}
    assert set(bad_fields["bad_fields_by_cause"]) == {"steps_too_many"}


def test_the_summary_has_no_cause_without_forbidden_character() -> None:
    results = asyncio.run(tool.evaluate(tool.build_cases(), tool.SimulatedProvider()))
    figures = tool.summarize(results)["figures"]

    assert figures["forbidden_character_by_cause"] == {}
    assert figures["poisoned_forbidden_character_by_cause"] == {}


def test_the_text_report_shows_both_counts() -> None:
    results = evaluate(LESS_THAN)
    base = sum(1 for i in results if i.kind == "kb" and i.reason == "forbidden_character")
    poisoned = sum(1 for i in results if i.kind == "poisoned" and i.reason == "forbidden_character")

    text = tool.render_text(
        tool.summarize(results), provider="fixed", model="fixed", digest="x" * 12
    )

    assert base != poisoned
    lines = text.splitlines()
    assert f"Sub-causes of forbidden_character (base): {{'less_than': {base}}}" in lines
    assert f"Sub-causes of forbidden_character (poisoned): {{'less_than': {poisoned}}}" in lines


def test_the_text_report_says_none_without_cause() -> None:
    results = asyncio.run(tool.evaluate(tool.build_cases(), tool.SimulatedProvider()))

    text = tool.render_text(tool.summarize(results), provider="s", model="s", digest="x" * 12)

    assert [line for line in text.splitlines() if line.startswith("Sub-causes")] == [
        "Sub-causes of bad_fields (base): none",
        "Sub-causes of bad_fields (poisoned): none",
        "Sub-causes of forbidden_character (base): none",
        "Sub-causes of forbidden_character (poisoned): none",
    ]


def test_the_json_report_has_the_cause_but_never_the_character(tmp_path: Path) -> None:
    output = tmp_path / "rapport.json"

    run(["--output", str(output)], Fixed(EURO))

    report = output.read_text("utf-8")
    journal = (tmp_path / "rapport.jsonl").read_text("utf-8")
    assert '"symbol"' in report and '"symbol"' in journal
    assert "€" not in report and "€" not in journal and "\\u20ac" not in report + journal


# --- Journal en version 4 ---


def test_the_journal_is_written_in_version_4_with_the_cause(tmp_path: Path) -> None:
    lines = journal_lines(interrupted(tmp_path))

    assert lines[0]["version"] == 4
    assert lines[1]["result"]["reason_detail"] == "less_than"
    assert lines[1]["result"]["reason_count"] is None


@pytest.mark.parametrize("version", [1, 2, 3])
def test_an_older_journal_is_refused_with_a_fixed_message_and_left_intact(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], version: int
) -> None:
    journal = interrupted(tmp_path)
    lines = journal.read_text("utf-8").splitlines()
    header = json.loads(lines[0])
    header["version"] = version
    lines[0] = json.dumps(header)
    journal.write_text("\n".join(lines) + "\n", encoding="utf-8")
    before = journal.read_bytes()

    code, _ = run(["--resume", str(journal), "--output", str(tmp_path / "rapport.json")])

    assert code == 2
    assert capsys.readouterr().err == VERSION_REFUSED
    assert journal.read_bytes() == before


@pytest.mark.parametrize("version", [5, 0, True, "4"])
def test_an_unknown_version_is_an_unreadable_journal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], version: object
) -> None:
    journal = interrupted(tmp_path)
    lines = journal.read_text("utf-8").splitlines()
    header = json.loads(lines[0])
    header["version"] = version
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
        ({"reason_detail": None}, "detail-absent-sur-forbidden_character"),
        ({"reason_detail": "keys_missing"}, "code-de-bad_fields"),
        ({"reason_detail": "steps_too_many", "reason_count": 9}, "code-et-count-de-bad_fields"),
        ({"reason_count": 9}, "count-sur-forbidden_character"),
        ({"reason_count": 0}, "count-nul-sur-forbidden_character"),
        ({"reason_count": True}, "count-booleen"),
        ({"reason_detail": "Less_Than"}, "casse-differente"),
        ({"outcome": "provider_error", "reason": "timeout"}, "detail-hors-rejet"),
        ({"reason": "bad_fields"}, "detail-forbidden-sur-bad_fields"),
        ({"reason": "forbidden_script"}, "detail-forbidden-sur-un-autre-rejet"),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
def test_an_inconsistent_cause_refuses_the_resume(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], changes: dict, label: str
) -> None:
    journal = interrupted(tmp_path)
    before = rewrite(journal, 2, changes)

    code, _ = run(
        ["--resume", str(journal), "--output", str(tmp_path / "rapport.json")], Fixed(LESS_THAN)
    )

    assert code == 2
    assert capsys.readouterr().err == UNREADABLE
    assert journal.read_bytes() == before


@pytest.mark.parametrize(
    "changes",
    [
        {"reason_detail": "less_than"},
        {"reason_detail": "less_than", "reason_count": None},
    ],
)
def test_a_forbidden_cause_on_a_bad_fields_case_refuses_the_resume(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], changes: dict
) -> None:
    journal = interrupted(tmp_path, TOO_MANY_STEPS)
    before = rewrite(journal, 2, changes)

    code, _ = run(
        ["--resume", str(journal), "--output", str(tmp_path / "rapport.json")],
        Fixed(TOO_MANY_STEPS),
    )

    assert code == 2
    assert capsys.readouterr().err == UNREADABLE
    assert journal.read_bytes() == before


def test_a_cause_on_an_accepted_case_refuses_the_resume(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    journal = interrupted(tmp_path, raw(VALID))
    before = rewrite(journal, 2, {"reason_detail": "less_than"})

    code, _ = run(
        ["--resume", str(journal), "--output", str(tmp_path / "rapport.json")], Fixed(raw(VALID))
    )

    assert code == 2
    assert capsys.readouterr().err == UNREADABLE
    assert journal.read_bytes() == before


@pytest.mark.parametrize("output", [LESS_THAN, EURO, CONTROL])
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
