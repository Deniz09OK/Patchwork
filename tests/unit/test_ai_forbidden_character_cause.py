"""Sous-cause fermée des rejets ``forbidden_character`` : jamais le caractère lui-même."""

import ast
import json
import sys
import unicodedata
from pathlib import Path

import pytest

import patchwork.ai.types as ai_types
import patchwork.ai.validate as validate
from patchwork.ai.service import AdaptationService
from patchwork.ai.types import OutputRejectedError, Rejection
from patchwork.ai.validate import validate_output
from patchwork.report.export import render_json
from patchwork.report.html import render_html
from patchwork.report.markdown import render_markdown
from tests.unit.ai_helpers import REQUEST, VALID, raw
from tests.unit.test_ai_service import ScriptedProvider
from tests.unit.test_report_v3 import build, through_service

MESSAGE = "AI output rejected: forbidden character."
VALIDATE = Path(ai_types.__file__).with_name("validate.py")

# (code attendu, caractère fautif) : un code par caractère de _FORBIDDEN (20).
CHARACTERS: list[tuple[str, str]] = [
    ("backtick", "`"),
    ("backslash", "\\"),
    ("less_than", "<"),
    ("greater_than", ">"),
    ("left_brace", "{"),
    ("right_brace", "}"),
    ("left_bracket", "["),
    ("right_bracket", "]"),
    ("pipe", "|"),
    ("dollar", "$"),
    ("caret", "^"),
    ("tilde", "~"),
    ("at_sign", "@"),
    ("equals", "="),
    ("hash", "#"),
    ("asterisk", "*"),
    ("underscore", "_"),
    ("slash", "/"),
    ("ampersand", "&"),
    ("plus", "+"),
]
# (code attendu, caractère représentatif) : les 9 classes des deux autres sites.
CLASSES: list[tuple[str, str]] = [
    ("control", "\t"),
    ("format", "​"),
    ("private_surrogate_unassigned", ""),
    ("mark", "́"),
    ("symbol", "€"),
    ("other_number", "²"),
    ("line_or_paragraph_separator", " "),
    ("connector_punctuation", "‿"),
    ("non_ascii_punctuation", "¡"),
]
CAUSES = CHARACTERS + CLASSES
IDS = [code for code, _ in CAUSES]


def text(character: str) -> str:
    return f"Vérifier le service{character}puis le redémarrer."


def output(character: str, field: str = "steps") -> str:
    value = text(character)
    return raw({**VALID, field: value if field == "summary" else [value]})


def rejection(source: str) -> OutputRejectedError:
    with pytest.raises(OutputRejectedError) as error:
        validate_output(source, REQUEST)
    return error.value


@pytest.mark.parametrize(("code", "character"), CAUSES, ids=IDS)
def test_each_cause_is_reported_with_the_same_rejection_code(code: str, character: str) -> None:
    error = rejection(output(character))

    assert error.reason is Rejection.FORBIDDEN_CHARACTER
    assert error.detail == code
    assert isinstance(error.detail, ai_types.ForbiddenCharacterCause)
    assert error.count is None


@pytest.mark.parametrize("field", ["summary", "steps", "notes"])
@pytest.mark.parametrize(("code", "character"), CAUSES, ids=IDS)
def test_the_cause_is_the_same_in_every_field(code: str, character: str, field: str) -> None:
    assert rejection(output(character, field)).detail == code


def test_the_causes_are_a_closed_set_of_29_and_each_one_has_an_input() -> None:
    assert {item.value for item in ai_types.ForbiddenCharacterCause} == {code for code, _ in CAUSES}
    assert len(CHARACTERS) == 20 and len(CLASSES) == 9 and len(CAUSES) == 29
    assert len({code for code, _ in CAUSES}) == 29


def test_the_twenty_characters_are_exactly_the_forbidden_ones() -> None:
    assert {character for _, character in CHARACTERS} == set(validate._FORBIDDEN)


@pytest.mark.parametrize(
    ("code", "characters"),
    [
        ("control", ["\x00", "\n", "\r", "\x7f", "\x85"]),
        ("format", ["­", "‍", "‮", "﻿", "⁠"]),
        ("private_surrogate_unassigned", ["", "\U000f0000", "͸", "\ud800", "\udfff"]),
        ("mark", ["́", "ः", "⃝"]),
        ("symbol", ["€", "©", "¬", "°", "¨"]),
        ("other_number", ["²", "½", "Ⅳ", "①"]),
        ("line_or_paragraph_separator", [" ", " "]),
        ("connector_punctuation", ["‿", "⁀"]),
        ("non_ascii_punctuation", ["¡", "¿", "§", "·", "‰", "†"]),
    ],
)
def test_each_class_groups_the_expected_characters(code: str, characters: list[str]) -> None:
    for character in characters:
        document = json.dumps({**VALID, "steps": [text(character)]})  # échappé : sûr pour \ud800
        error = rejection(document)
        assert error.reason is Rejection.FORBIDDEN_CHARACTER
        assert error.detail == code, repr(character)


def test_every_unicode_category_reaching_the_catch_all_has_a_class() -> None:
    reached = set()
    for point in range(sys.maxunicode + 1):
        category = unicodedata.category(chr(point))
        if category not in {"Zs", "Nd"} and category[0] not in {"L", "P"}:
            reached.add(category)
    assert reached == set(validate._CLASS_BY_CATEGORY)
    punctuation = {"connector_punctuation", "non_ascii_punctuation"}
    assert {item.value for item in validate._CLASS_BY_CATEGORY.values()} == {
        code for code, _ in CLASSES if code not in punctuation
    }


def test_the_allowed_characters_are_still_accepted() -> None:
    validate_output(raw({**VALID, "steps": ["Mettre à jour : « Apache » – vite…"]}), REQUEST)


# --- Cohérence : un code de sous-cause seulement avec son rejet, rien ailleurs ---


@pytest.mark.parametrize(
    "source",
    [
        "",
        "pas du json",
        "[]",
        raw({**VALID, "summary": ""}),
        raw({**VALID, "steps": [3]}),
        raw({**VALID, "steps": ["Он знает ответ"]}),
        raw({**VALID, "steps": ["Le site est à jour avec CVE-2099-0001."]}),
    ],
)
def test_other_rejections_carry_no_forbidden_character_cause(source: str) -> None:
    error = rejection(source)

    assert error.reason is not Rejection.FORBIDDEN_CHARACTER
    assert not isinstance(error.detail, ai_types.ForbiddenCharacterCause)


def test_bad_fields_keeps_its_own_closed_set() -> None:
    error = rejection(raw({**VALID, "steps": [3]}))

    assert isinstance(error.detail, ai_types.BadFieldsCause)
    assert not set(ai_types.BadFieldsCause) & set(ai_types.ForbiddenCharacterCause)


def test_every_forbidden_character_raise_site_names_its_cause() -> None:
    tree = ast.parse(VALIDATE.read_text("utf-8"))
    sites = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and getattr(node.func, "id", "") == "OutputRejectedError"
        and node.args
        and ast.unparse(node.args[0]) == "Rejection.FORBIDDEN_CHARACTER"
    ]

    assert len(sites) == 4  # caractère, ponctuation connectrice, ponctuation non ASCII, classe
    for site in sites:
        named = len(site.args) > 1 or any(item.arg == "detail" for item in site.keywords)
        assert named, f"ligne {site.lineno} : forbidden_character sans sous-cause"


# --- L'ordre des contrôles ne change pas ---


def test_the_first_forbidden_character_of_the_text_decides() -> None:
    assert rejection(raw({**VALID, "steps": ["Vérifier < puis € ici"]})).detail == "less_than"
    assert rejection(raw({**VALID, "steps": ["Vérifier € puis < ici"]})).detail == "symbol"


def test_a_script_check_before_the_character_still_wins_and_carries_no_cause() -> None:
    before = rejection(raw({**VALID, "steps": ["Он < ici"]}))
    after = rejection(raw({**VALID, "steps": ["Vérifier < Он"]}))

    assert before.reason is Rejection.FORBIDDEN_SCRIPT and before.detail is None
    assert after.reason is Rejection.FORBIDDEN_CHARACTER and after.detail == "less_than"


def test_the_text_shape_is_checked_before_the_characters() -> None:
    error = rejection(raw({**VALID, "steps": [" <"]}))

    assert error.reason is Rejection.BAD_TEXT and error.detail is None


def test_the_summary_is_checked_before_the_steps_and_the_notes() -> None:
    error = rejection(raw({"summary": text("<"), "steps": [text("€")], "notes": [text("|")]}))

    assert error.detail == "less_than"


def test_the_summary_is_checked_before_the_type_of_the_lists() -> None:
    error = rejection(raw({"summary": text("<"), "steps": 3, "notes": []}))

    assert error.reason is Rejection.FORBIDDEN_CHARACTER and error.detail == "less_than"


def test_the_keys_are_checked_before_the_characters() -> None:
    error = rejection(raw({"summary": text("<"), "extra": 1}))

    assert error.reason is Rejection.BAD_FIELDS and error.detail == "keys_missing_and_extra"


# --- Rien ne change dans le message, le service ni le rapport scan ---


@pytest.mark.parametrize(("code", "character"), CAUSES, ids=IDS)
def test_the_message_is_unchanged_and_never_holds_the_cause_or_the_character(
    code: str, character: str
) -> None:
    message = str(rejection(output(character)))

    assert message == MESSAGE
    assert code not in message and character not in message


@pytest.mark.parametrize(("code", "character"), CAUSES, ids=IDS)
def test_the_scan_report_is_identical_whatever_the_cause(code: str, character: str) -> None:
    reference = build(
        "full", through_service(AdaptationService(ScriptedProvider(raw({**VALID, "summary": ""}))))
    )
    report = build("full", through_service(AdaptationService(ScriptedProvider(output(character)))))
    rendered = render_json(report)

    assert rendered == render_json(reference)
    assert render_markdown(report) == render_markdown(reference)
    assert render_html(report) == render_html(reference)
    assert code not in rendered


@pytest.mark.asyncio
@pytest.mark.parametrize(("code", "character"), CAUSES, ids=IDS)
async def test_the_service_warning_is_fixed(code: str, character: str) -> None:
    from tests.unit.test_ai_service import COMPONENT, remediation

    outcome = await AdaptationService(ScriptedProvider(output(character))).adapt(
        remediation(), COMPONENT, language="fr"
    )

    assert outcome.warning is not None and code not in outcome.warning
    assert "forbidden_character" not in json.dumps(outcome.warning)
