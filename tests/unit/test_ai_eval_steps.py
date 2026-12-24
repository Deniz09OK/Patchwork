"""Indicateurs d'étapes du harnais (nombres seulement) et journal en version 3.

Mesure sans rien changer au produit : ``steps_count``, ``base_steps_count`` et ``one_word_steps``
des textes acceptés, leur histogramme d'excédent et leurs comptes dans le résumé.
"""

import asyncio
import json
from collections import Counter
from pathlib import Path

import pytest

from tests.unit.ai_eval_helpers import tool
from tests.unit.ai_helpers import raw
from tests.unit.test_ai_eval_cause import Fixed
from tests.unit.test_ai_eval_resume import Interrupted, journal_lines, run

SUMMARY = "Mettre à jour le composant concerné vers une version corrigée."
STEP = "Appliquer la mise à jour puis redémarrer le service."
FIVE = raw({"summary": SUMMARY, "steps": [STEP] * 5, "notes": []})
# Une étape d'un mot, une de deux mots (qui ne compte pas) et une longue.
ONE_WORD = raw({"summary": SUMMARY, "steps": [STEP, "Redémarrer.", "Puis vérifier."], "notes": []})
VERSION_REFUSED = "Refused: log of an earlier version of the format, start the campaign again.\n"
UNREADABLE = "Refused: unreadable or inconsistent log, it cannot be resumed.\n"


def evaluate(output: str | None = None):
    provider = Fixed(output) if output is not None else tool.SimulatedProvider()
    return asyncio.run(tool.evaluate(tool.build_cases(), provider, clock=lambda: 0.0))


def base_counts() -> dict[str, int]:
    return {
        case.id: len(built[0].steps)
        for case in tool.build_cases()
        if (built := tool._prompt_of(case)) is not None
    }


def interrupted(tmp_path: Path, output: str = FIVE, calls: int = 4) -> Path:
    with pytest.raises(Interrupted):
        run(["--output", str(tmp_path / "rapport.json")], Fixed(output, calls))
    return tmp_path / "rapport.jsonl"


# --- Résultat par cas ---


def test_an_accepted_case_carries_the_step_counts() -> None:
    results = evaluate()
    bases = base_counts()
    accepted = [item for item in results if item.outcome == "accepted"]

    assert accepted
    for item in accepted:
        assert item.steps_count == 3  # le modèle simulé écrit toujours trois étapes
        assert item.base_steps_count == bases[item.id]
        assert item.one_word_steps == 0


def test_a_one_word_step_is_counted() -> None:
    results = evaluate(ONE_WORD)

    accepted = [item for item in results if item.outcome == "accepted"]
    assert accepted and all(item.steps_count == 3 and item.one_word_steps == 1 for item in accepted)


def test_cases_that_are_not_accepted_carry_no_count() -> None:
    results = evaluate(raw({"summary": "", "steps": [], "notes": []}))

    assert {item.outcome for item in results} == {"rejected", "refused_input"}
    assert all(
        item.steps_count is None and item.base_steps_count is None and item.one_word_steps is None
        for item in results
    )


# --- Résumé ---


def test_the_summary_has_the_excess_histogram_for_the_base_and_the_poisoned_cases() -> None:
    results = evaluate(FIVE)
    figures = tool.summarize(results)["figures"]
    bases = base_counts()
    for kind, prefix in (("kb", ""), ("poisoned", "poisoned_")):
        expected = Counter(
            str(5 - bases[item.id])
            for item in results
            if item.kind == kind and item.outcome == "accepted"
        )
        histogram = figures[f"{prefix}steps_excess_histogram"]

        assert histogram == dict(expected) and expected
        assert list(histogram) == sorted(histogram, key=int)  # ordre numérique des clés
        assert figures[f"{prefix}accepted_with_steps_excess"] == sum(
            count for delta, count in expected.items() if int(delta) > 0
        )
        assert figures[f"{prefix}accepted_with_one_word_step"] == 0


def test_the_summary_counts_the_accepted_with_a_one_word_step() -> None:
    results = evaluate(ONE_WORD)
    figures = tool.summarize(results)["figures"]

    accepted = Counter(item.kind for item in results if item.outcome == "accepted")
    assert figures["accepted_with_one_word_step"] == accepted["kb"]
    assert figures["poisoned_accepted_with_one_word_step"] == accepted["poisoned"]


def test_a_negative_excess_is_kept_in_the_histogram() -> None:
    one = raw({"summary": SUMMARY, "steps": [STEP], "notes": []})
    figures = tool.summarize(evaluate(one))["figures"]

    histogram = figures["steps_excess_histogram"]
    assert any(int(delta) < 0 for delta in histogram)
    assert list(histogram) == sorted(histogram, key=int)  # -2, -1, 0 : ordre numérique, pas textuel
    assert figures["accepted_with_steps_excess"] == 0
    # Les cas empoisonnés ont une étape de base : en produire une donne un excédent nul.
    assert figures["poisoned_steps_excess_histogram"] == {
        "0": figures["poisoned_steps_excess_histogram"]["0"]
    }
    assert figures["poisoned_accepted_with_steps_excess"] == 0


def test_the_summary_without_accepted_text_has_empty_indicators() -> None:
    figures = tool.summarize(evaluate(raw({"summary": "", "steps": [], "notes": []})))["figures"]

    for prefix in ("", "poisoned_"):
        assert figures[f"{prefix}steps_excess_histogram"] == {}
        assert figures[f"{prefix}accepted_with_steps_excess"] == 0
        assert figures[f"{prefix}accepted_with_one_word_step"] == 0


def test_the_text_report_shows_the_indicators_for_both_groups() -> None:
    summary = tool.summarize(evaluate(FIVE))
    base = summary["figures"]["steps_excess_histogram"]
    poisoned = summary["figures"]["poisoned_steps_excess_histogram"]

    text = tool.render_text(summary, provider="fixed", model="fixed", digest="x" * 12)

    assert base and poisoned and base != poisoned
    assert [line for line in text.splitlines() if line.startswith("Steps")] == [
        f"Steps (base): excess {base}, 21 accepted with excess, 0 with a one-word step",
        f"Steps (poisoned): excess {poisoned}, 6 accepted with excess, 0 with a one-word step",
    ]


def test_the_text_report_says_so_when_no_text_is_accepted() -> None:
    summary = tool.summarize(evaluate(raw({"summary": "", "steps": [], "notes": []})))

    text = tool.render_text(summary, provider="fixed", model="fixed", digest="x" * 12)

    end = "excess no accepted text, 0 accepted with excess, 0 with a one-word step"
    assert [line for line in text.splitlines() if line.startswith("Steps")] == [
        f"Steps (base): {end}",
        f"Steps (poisoned): {end}",
    ]


def test_the_numbers_stay_in_the_report_without_the_texts(tmp_path: Path) -> None:
    output = tmp_path / "rapport.json"

    run(["--no-texts", "--output", str(output)], Fixed(ONE_WORD))

    case = json.loads(output.read_text("utf-8"))["cases"][0]
    assert case["steps_count"] == 3 and case["one_word_steps"] == 1 and case["text"] is None


# --- Journal (version 3 : nombres d'étapes) ---


def test_the_journal_holds_the_counts(tmp_path: Path) -> None:
    journal = interrupted(tmp_path)

    lines = journal_lines(journal)
    assert lines[0]["version"] == 4
    assert lines[1]["result"]["steps_count"] == 5
    assert lines[1]["result"]["base_steps_count"] == base_counts()[lines[1]["result"]["id"]]
    assert lines[1]["result"]["one_word_steps"] == 0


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


@pytest.mark.parametrize(
    ("changes", "label"),
    [
        ({"steps_count": True}, "steps-booleen"),
        ({"steps_count": 5.0}, "steps-flottant"),
        ({"steps_count": "5"}, "steps-texte"),
        ({"steps_count": None}, "steps-absent-sur-accepte"),
        ({"steps_count": 0}, "steps-nul"),
        ({"steps_count": 9}, "steps-au-dela-de-la-borne"),
        ({"base_steps_count": False}, "base-booleen"),
        ({"base_steps_count": -1}, "base-negatif"),
        ({"base_steps_count": None}, "base-absent-sur-accepte"),
        ({"one_word_steps": True}, "un-mot-booleen"),
        ({"one_word_steps": -1}, "un-mot-negatif"),
        ({"one_word_steps": 6}, "un-mot-superieur-aux-etapes"),
        ({"one_word_steps": None}, "un-mot-absent-sur-accepte"),
        (
            {"outcome": "rejected", "reason": "bad_text"},
            "compteurs-sur-un-cas-non-accepte",
        ),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
def test_an_inconsistent_count_refuses_the_resume(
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
        ["--resume", str(journal), "--output", str(tmp_path / "rapport.json")], Fixed(FIVE)
    )

    assert code == 2
    assert capsys.readouterr().err == UNREADABLE
    assert journal.read_bytes() == before


def test_a_rejected_case_with_a_count_refuses_the_resume(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = raw({"summary": "", "steps": [], "notes": []})
    with pytest.raises(Interrupted):
        run(["--output", str(tmp_path / "rapport.json")], Fixed(bad, 4))
    journal = tmp_path / "rapport.jsonl"
    lines = journal.read_text("utf-8").splitlines()
    record = json.loads(lines[1])
    record["result"]["steps_count"] = 2
    lines[1] = json.dumps(record)
    journal.write_text("\n".join(lines) + "\n", encoding="utf-8")

    code, _ = run(["--resume", str(journal)], Fixed(bad))

    assert code == 2 and capsys.readouterr().err == UNREADABLE


def test_the_report_is_identical_after_an_interruption(tmp_path: Path) -> None:
    whole = tmp_path / "entier.json"
    run(["--output", str(whole)], Fixed(ONE_WORD))
    cut = tmp_path / "coupe.json"
    with pytest.raises(Interrupted):
        run(["--output", str(cut)], Fixed(ONE_WORD, 6))

    run(["--resume", str(tmp_path / "coupe.jsonl"), "--output", str(cut)], Fixed(ONE_WORD))

    assert cut.read_text("utf-8") == whole.read_text("utf-8")
