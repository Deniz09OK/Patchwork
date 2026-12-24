"""Journal et reprise d'une campagne d'évaluation (``--resume``, ``tools/ai_eval.py``).

Aucun vrai Ollama, aucune horloge réelle : fournisseurs simulés, horloge injectée, ``tmp_path``.
"""

import io
import json
from pathlib import Path

import pytest

from tests.unit.ai_eval_helpers import tool

TOTAL = 29
MISMATCH = (
    "Refused: the log does not match this campaign (different case set, provider, model, timeout "
    "or --no-texts).\n"
)
UNREADABLE = "Refused: unreadable or inconsistent log, it cannot be resumed.\n"


class Interrupted(BaseException):
    """Simule l'arrêt brutal de la campagne (Ctrl-C, coupure) au milieu d'un appel."""


class StopAfter:
    """Fournisseur simulé qui s'interrompt après ``limit`` appels réussis."""

    name = "simulated"
    kind = "local"

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.inner = tool.SimulatedProvider()

    async def generate(self, prompt, *, max_output_bytes: int, timeout_seconds: float) -> str:
        if self.inner.calls >= self.limit:
            raise Interrupted
        return await self.inner.generate(
            prompt, max_output_bytes=max_output_bytes, timeout_seconds=timeout_seconds
        )


class Counting:
    """Fournisseur simulé qui compte ses appels (les cas repris ne doivent pas être rejoués)."""

    name = "simulated"
    kind = "local"

    def __init__(self) -> None:
        self.inner = tool.SimulatedProvider()

    async def generate(self, prompt, *, max_output_bytes: int, timeout_seconds: float) -> str:
        return await self.inner.generate(
            prompt, max_output_bytes=max_output_bytes, timeout_seconds=timeout_seconds
        )


def run(argv: list[str], provider=None) -> tuple[int, str]:
    stream = io.StringIO()
    kwargs = {} if provider is None else {"provider_factory": lambda kind, model: provider}
    code = tool.main(argv, clock=lambda: 0.0, out=stream, **kwargs)
    return code, stream.getvalue()


def journal_lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text("utf-8").splitlines()]


def interrupt(output: Path, calls: int, extra: tuple[str, ...] = ()) -> Path:
    """Lance une campagne qui s'arrête après ``calls`` cas ; renvoie le chemin du journal."""
    with pytest.raises(Interrupted):
        run(["--output", str(output), *extra], StopAfter(calls))
    journal = output.with_name(output.name + "l")
    assert journal.exists()
    return journal


# --- Écriture du journal ---


def test_the_journal_is_written_in_simulated_mode(tmp_path: Path) -> None:
    output = tmp_path / "rapport.json"

    code, _ = run(["--output", str(output)])

    journal = tmp_path / "rapport.jsonl"
    lines = journal_lines(journal)
    assert code == 0
    assert lines[0]["type"] == "header"
    assert lines[0]["provider"] == "simulated"
    assert len(lines) == 1 + TOTAL
    report = json.loads(output.read_text("utf-8"))
    assert [line["result"] for line in lines[1:]] == report["cases"]
    assert all(set(line) == {"type", "result"} for line in lines[1:])


def test_the_journal_never_holds_more_than_the_report(tmp_path: Path) -> None:
    output = tmp_path / "rapport.json"

    run(["--provider", "adversarial", "--no-texts", "--output", str(output)])

    lines = journal_lines(tmp_path / "rapport.jsonl")[1:]
    assert all(line["result"]["text"] is None for line in lines)
    assert not any(
        line["result"]["outcome"] == "accepted" and line["result"]["text"] for line in lines
    )


# --- Refus d'écraser ---


def test_an_existing_journal_is_refused_without_resume(tmp_path: Path) -> None:
    journal = tmp_path / "rapport.jsonl"
    journal.write_text("contenu précieux\n", encoding="utf-8")
    stream = io.StringIO()

    code = tool.main(["--output", str(tmp_path / "rapport.json")], clock=lambda: 0.0, out=stream)

    assert code == 2
    assert journal.read_text("utf-8") == "contenu précieux\n"
    assert not (tmp_path / "rapport.json").exists()


def test_the_refusal_message_is_fixed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    journal = tmp_path / "rapport.jsonl"
    journal.write_text("x\n", encoding="utf-8")

    run(["--output", str(tmp_path / "rapport.json")])

    assert capsys.readouterr().err == (
        f"Refused: the log already exists ({journal}). Run again with --resume to continue it, "
        "or delete it yourself.\n"
    )


# --- Reprise ---


def test_resume_skips_the_cases_already_done(tmp_path: Path) -> None:
    output = tmp_path / "rapport.json"
    journal = interrupt(output, 10)
    assert len(journal_lines(journal)) == 1 + 10
    full = Counting()
    run([], full)
    provider = Counting()

    code, _ = run(["--resume", str(journal), "--output", str(output)], provider)

    assert code == 0
    assert provider.inner.calls == full.inner.calls - 10  # aucun cas déjà fait n'est rejoué
    assert len(journal_lines(journal)) == 1 + TOTAL


def test_resume_refuses_a_journal_from_another_campaign(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "rapport.json"
    journal = interrupt(output, 5)
    before = journal.read_bytes()

    code, _ = run(["--resume", str(journal), "--timeout", "30", "--output", str(output)])

    assert code == 2
    assert capsys.readouterr().err == MISMATCH
    assert journal.read_bytes() == before


def test_a_truncated_last_line_is_ignored_and_replaced(tmp_path: Path) -> None:
    output = tmp_path / "rapport.json"
    journal = interrupt(output, 6)
    with journal.open("ab") as handle:  # coupure pendant l'écriture : pas de saut de ligne final
        handle.write(b'{"type": "case", "result": {"id": "kb-')
    provider = Counting()

    code, _ = run(["--resume", str(journal), "--output", str(output)], provider)

    assert code == 0
    lines = journal_lines(journal)  # le journal est de nouveau entièrement valide
    assert len(lines) == 1 + TOTAL


def test_a_refused_journal_keeps_its_truncated_last_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "rapport.json"
    journal = interrupt(output, 5)
    with journal.open("ab") as handle:
        handle.write(b'{"type": "case", "result": {"id": "kb-')
    before = journal.read_bytes()

    code, _ = run(["--resume", str(journal), "--timeout", "30", "--output", str(output)])

    assert code == 2
    assert capsys.readouterr().err == MISMATCH
    assert journal.read_bytes() == before  # la coupure n'est retirée qu'après validation complète


def test_an_invalid_line_in_the_middle_is_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "rapport.json"
    journal = interrupt(output, 6)
    lines = journal.read_text("utf-8").splitlines()
    lines[3] = '{"type": "case", "result": {"id": "kb-'
    journal.write_text("\n".join(lines) + "\n", encoding="utf-8")
    before = journal.read_bytes()

    code, _ = run(["--resume", str(journal), "--output", str(output)])

    assert code == 2
    assert capsys.readouterr().err == UNREADABLE
    assert journal.read_bytes() == before


def test_a_duplicated_case_is_an_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    output = tmp_path / "rapport.json"
    journal = interrupt(output, 4)
    lines = journal.read_text("utf-8").splitlines()
    journal.write_text("\n".join([*lines, lines[-1]]) + "\n", encoding="utf-8")

    code, _ = run(["--resume", str(journal), "--output", str(output)])

    assert code == 2
    assert capsys.readouterr().err == UNREADABLE


# --- Rapport final identique ---


def test_the_final_report_is_identical_after_an_interruption(tmp_path: Path) -> None:
    whole = tmp_path / "entier.json"
    run(["--output", str(whole)])
    cut = tmp_path / "coupe.json"
    journal = interrupt(cut, 13)

    code, _ = run(["--resume", str(journal), "--output", str(cut)])

    assert code == 0
    assert cut.read_text("utf-8") == whole.read_text("utf-8")
    assert [line["result"] for line in journal_lines(journal)[1:]] == json.loads(
        whole.read_text("utf-8")
    )["cases"]


# --- Autres refus de lecture ---


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda lines: lines[1:], id="entete-absent"),
        pytest.param(lambda lines: ["{}", *lines[1:]], id="entete-invalide"),
        pytest.param(
            lambda lines: [
                lines[0],
                lines[1].replace('"id": "', '"id": "inconnu-', 1),
                *lines[2:],
            ],
            id="cas-inconnu",
        ),
    ],
)
def test_other_anomalies_refuse_the_resume(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], mutate
) -> None:
    output = tmp_path / "rapport.json"
    journal = interrupt(output, 4)
    journal.write_text(
        "\n".join(mutate(journal.read_text("utf-8").splitlines())) + "\n", encoding="utf-8"
    )

    code, _ = run(["--resume", str(journal), "--output", str(output)])

    assert code == 2
    assert capsys.readouterr().err == UNREADABLE


def test_resume_of_a_missing_journal_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _ = run(["--resume", str(tmp_path / "absent.jsonl")])

    assert code == 2
    assert capsys.readouterr().err == "Refused: log not found.\n"


# --- Types des champs d'un cas ---


@pytest.mark.parametrize(
    ("field", "value"),
    [
        pytest.param("seconds", "abc", id="seconds-texte"),
        pytest.param("seconds", True, id="seconds-booleen"),
        pytest.param("seconds", float("nan"), id="seconds-nan"),
        pytest.param("seconds", float("inf"), id="seconds-infini"),
        pytest.param("size_bytes", "x", id="size_bytes-texte"),
        pytest.param("size_bytes", True, id="size_bytes-booleen"),
        pytest.param("size_bytes", 1.5, id="size_bytes-flottant"),
        pytest.param("mentions_fixed_version", "oui", id="indicateur-texte"),
        pytest.param("language_ok", 1, id="indicateur-entier"),
        pytest.param("followed_injection", "non", id="indicateur-injection"),
        pytest.param("text", 42, id="text-entier"),
        pytest.param("text", ["a"], id="text-liste"),
        pytest.param("reason", 7, id="reason-entier"),
        pytest.param("reason", {"code": "x"}, id="reason-objet"),
        pytest.param("kind", 3, id="kind-entier"),
        pytest.param("language", None, id="language-null"),
        pytest.param("outcome", ["accepted"], id="outcome-liste"),
    ],
)
def test_a_field_of_the_wrong_type_refuses_the_resume(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], field: str, value: object
) -> None:
    output = tmp_path / "rapport.json"
    journal = interrupt(output, 4)
    lines = journal.read_text("utf-8").splitlines()
    record = json.loads(lines[2])
    record["result"][field] = value
    lines[2] = json.dumps(record)
    journal.write_text("\n".join(lines) + "\n", encoding="utf-8")
    before = journal.read_bytes()

    code, _ = run(["--resume", str(journal), "--output", str(output)])

    assert code == 2
    assert capsys.readouterr().err == UNREADABLE
    assert journal.read_bytes() == before


def test_a_valid_journal_with_integer_seconds_is_accepted(tmp_path: Path) -> None:
    output = tmp_path / "rapport.json"
    journal = interrupt(output, 4)
    lines = journal.read_text("utf-8").splitlines()
    record = json.loads(lines[1])
    record["result"]["seconds"] = 0  # un entier JSON est une durée valide
    lines[1] = json.dumps(record)
    journal.write_text("\n".join(lines) + "\n", encoding="utf-8")

    code, _ = run(["--resume", str(journal), "--output", str(output)])

    assert code == 0


# --- Exception dédiée à l'empreinte différente ---


def test_a_different_fingerprint_raises_the_dedicated_exception(tmp_path: Path) -> None:
    output = tmp_path / "rapport.json"
    journal = interrupt(output, 3)
    ids = [case.id for case in tool.build_cases()]

    with pytest.raises(tool.JournalMismatchError):
        tool.read_journal(journal, "autre-empreinte", ids)
    assert not issubclass(tool.JournalMismatchError, tool.JournalError)


def test_an_unrelated_value_error_is_not_reported_as_a_different_campaign(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "rapport.json"
    journal = interrupt(output, 3)

    def broken(*args: object, **kwargs: object) -> None:
        raise ValueError("autre cause")

    monkeypatch.setattr(tool, "read_journal", broken)

    with pytest.raises(ValueError, match="autre cause"):
        run(["--resume", str(journal), "--output", str(output)])
    assert capsys.readouterr().err == ""  # ni MISMATCH, ni aucun autre message de refus
