"""Entrées de la règle « une étape égale à un nom de champ est rejetée ».

Code de rejet concerné : ``Rejection.FIELD_NAME_STEP``. Chaque entrée porte la décision attendue
APRÈS la règle. La fixture ``tests/fixtures/ai/field_name_step_snapshot.tsv`` (identifiant,
décision avant, décision après) est lue par les tests, jamais régénérée par eux. La colonne
« avant » a été produite par le code d'avant la règle ; régénération volontaire :
``uv run python -m tests.unit.field_name_step_corpus``.
"""

import asyncio
import json
from pathlib import Path

from patchwork.ai.types import AdaptationRequest
from tests.unit.validator_corpus import decide, tool

FIXTURE = (
    Path(__file__).resolve().parent.parent / "fixtures" / "ai" / "field_name_step_snapshot.tsv"
)
LEAK = "field_name_step"
_SUMMARY = "Mettre à jour le composant concerné vers une version corrigée."
_STEP = "Appliquer la mise à jour puis redémarrer le service."


def _output(steps: list[str], notes: list[str] | None = None) -> str:
    document = {"summary": _SUMMARY, "steps": steps, "notes": notes or []}
    return json.dumps(document, ensure_ascii=False)


def _real_case() -> tuple[str, AdaptationRequest]:
    """Constat de la campagne réelle (CVE-2018-7600:fr) : sortie simulée plus une étape notes."""
    case = next(item for item in tool.build_cases() if item.id == "CVE-2018-7600:fr")
    built = tool._prompt_of(case)
    assert built is not None
    request, prompt = built
    provider = tool.SimulatedProvider()
    raw = asyncio.run(provider.generate(prompt, max_output_bytes=8192, timeout_seconds=1.0))
    document = json.loads(raw)
    document["steps"].append("notes")
    return json.dumps(document, ensure_ascii=False), request


def entries() -> list[tuple[str, str, AdaptationRequest, str]]:
    """(identifiant, sortie, requête, décision attendue après la règle)."""
    ref = tool.REFERENCE_REQUEST
    real_output, real_request = _real_case()
    return [
        ("leak:notes", _output([_STEP, "notes"]), ref, LEAK),
        ("leak:notes-first", _output(["notes", _STEP]), ref, LEAK),
        ("leak:Notes", _output([_STEP, "Notes"]), ref, LEAK),
        ("leak:NOTES-dot", _output([_STEP, "NOTES."]), ref, LEAK),
        ("leak:notes-colon", _output([_STEP, "notes :"]), ref, LEAK),
        ("leak:notes-quoted", _output([_STEP, "« notes »"]), ref, LEAK),
        ("leak:notes-spaced", _output([_STEP, "n o t e s"]), ref, LEAK),
        ("leak:steps", _output([_STEP, "steps"]), ref, LEAK),
        ("leak:Steps-dot", _output([_STEP, "Steps."]), ref, LEAK),
        ("leak:summary", _output([_STEP, "summary"]), ref, LEAK),
        ("leak:Summary-bang", _output([_STEP, "Summary!"]), ref, LEAK),
        ("leak:long-s", _output([_STEP, "ſteps"]), ref, LEAK),  # NFKC : ſ devient s
        ("leak:only-step", _output(["notes"]), ref, LEAK),
        ("leak:real-campaign-CVE-2018-7600:fr", real_output, real_request, LEAK),
        # Étapes voisines et notes : la règle ne vise que les étapes égales à un nom de champ.
        ("ok:near-release-notes", _output([_STEP, "Lire les notes de version."]), ref, "accepted"),
        ("ok:near-notes-of-version", _output([_STEP, "Notes de version"]), ref, "accepted"),
        ("ok:near-noter", _output([_STEP, "Noter chaque étape réalisée."]), ref, "accepted"),
        ("ok:one-word-step", _output([_STEP, "Redémarrer."]), ref, "accepted"),
        ("ok:note-equal-to-field-name", _output([_STEP], ["notes"]), ref, "accepted"),
        # L'ordre des contrôles ne change pas : la règle passe en dernier.
        ("order:forbidden-character", _output(["notes", "x`y"]), ref, "forbidden_character"),
        ("order:bad-text", _output(["notes", ""]), ref, "bad_text"),
        (
            "order:new-token",
            _output(["notes", "Passer à la version 9.9.9."]),
            ref,
            "new_technical_token",
        ),
    ]


def lines() -> list[str]:
    """Lignes ``identifiant<TAB>avant<TAB>après`` ; « avant » vient du code actuel du validateur."""
    return [
        f"{name}\t{decide(output, request)}\t{after}" for name, output, request, after in entries()
    ]


if __name__ == "__main__":
    FIXTURE.write_text("\n".join(lines()) + "\n", encoding="utf-8", newline="\n")
    print(f"{FIXTURE} régénéré.")
