"""Types de la couche IA : requête d'adaptation à champs typés, prompt, texte adapté, erreurs.

Une ``AdaptationRequest`` ne se construit que depuis des champs autorisés et validés. Elle ne
contient jamais : hôte, URL (cible, preuve ou référence), adresse IP, cookie, jeton, paramètre de
requête, description NVD, extrait de configuration ni texte libre de l'utilisateur. Toute valeur qui
sort du format attendu est refusée (``UnsafeInputError``), jamais corrigée.
"""

import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

from patchwork.models import Component, Remediation, RemediationMatch

Language = Literal["fr", "en"]

MAX_TITLE = 200
MAX_SUMMARY = 2_000
MAX_STEP = 500
MAX_STEPS = 20
MAX_FIXED_IN = 10

_COMPONENT = re.compile(r"[a-z][a-z0-9-]{0,39}", re.ASCII)
_VERSION = re.compile(r"[0-9]+(?:\.[0-9A-Za-z]{1,12}){0,4}(?:[-+~][0-9A-Za-z.]{1,20})?", re.ASCII)
_ENTRY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,79}", re.ASCII)
_ALLOWED_CONTROLS = frozenset("\n\t")


class Platform(StrEnum):
    """Indice de plateforme : valeurs fixes, jamais du texte libre."""

    DEBIAN = "debian"
    UBUNTU = "ubuntu"
    RHEL = "rhel"
    ALPINE = "alpine"
    DOCKER = "docker"
    WINDOWS = "windows"


class AIError(Exception):
    """Erreur de la couche IA. Le message ne contient jamais de contenu de scan ni de secret."""


class UnsafeInputError(AIError):
    """Une donnée destinée au prompt sort du format autorisé : aucune adaptation n'est tentée."""


class AIDisabledError(AIError):
    """L'IA n'est pas activée : aucun fournisseur n'est appelé."""


class ProviderConfigError(AIError):
    """Réglage de fournisseur refusé (URL non loopback, modèle invalide...) : rien n'est appelé."""


class ProviderProblem(StrEnum):
    """What ``patchwork ai test`` must tell apart. Closed codes, without content."""

    UNREACHABLE = "unreachable"
    LATE = "late"
    KEY = "key"  # a local server asks for a key, or a service refuses the one it received
    CUT = "cut"  # the model stopped at the length limit
    ANSWER = "answer"  # any other answer that cannot be used


class ProviderError(AIError):
    """Le fournisseur n'a pas pu répondre correctement (injoignable, délai, réponse invalide).

    Le message est fixe : il ne reprend jamais le texte du serveur, du prompt ni de la réponse.
    L'appelant se replie sur le texte de la base. ``status`` is the HTTP code of a refusal,
    ``retry_after`` the wait in seconds that the service asks for, and ``final`` says that another
    request of the same scan would be refused too.
    """

    def __init__(
        self,
        message: str,
        *,
        problem: ProviderProblem = ProviderProblem.ANSWER,
        status: int | None = None,
        retry_after: float | None = None,
        final: bool = False,
    ) -> None:
        super().__init__(message)
        self.problem = problem
        self.status = status
        self.retry_after = retry_after
        self.final = final


class Rejection(StrEnum):
    """Pourquoi une sortie est rejetée en entier. Codes fermés, sans contenu."""

    EMPTY = "empty"
    TOO_LARGE = "too_large"
    NOT_JSON = "not_json"
    DUPLICATE_KEY = "duplicate_key"
    NOT_OBJECT = "not_object"
    BAD_FIELDS = "bad_fields"  # champs manquants, en trop ou de mauvais type
    BAD_TEXT = "bad_text"  # texte vide, trop long, avec espaces en bord ou sans lettres
    FORBIDDEN_CHARACTER = "forbidden_character"
    FORBIDDEN_SCRIPT = "forbidden_script"  # lettre hors alphabet latin, chiffre non ASCII...
    ENCODED_BLOB = "encoded_blob"
    NEW_TECHNICAL_TOKEN = "new_technical_token"  # CVE, version, nombre, URL, IP, commande...
    PROMPT_LEAK = "prompt_leak"
    # Une étape égale, après normalisation, à un nom de champ du format (summary, steps, notes).
    FIELD_NAME_STEP = "field_name_step"


class BadFieldsCause(StrEnum):
    """Sous-cause fermée d'un rejet ``bad_fields`` : jamais le contenu de la sortie."""

    KEYS_MISSING = "keys_missing"  # une clé requise manque
    KEYS_EXTRA = "keys_extra"  # une clé inconnue en trop
    KEYS_MISSING_AND_EXTRA = "keys_missing_and_extra"
    SUMMARY_NOT_STRING = "summary_not_string"
    STEPS_NOT_LIST = "steps_not_list"
    STEPS_TOO_FEW = "steps_too_few"  # aucune étape
    STEPS_TOO_MANY = "steps_too_many"  # plus de 8 étapes
    STEPS_ITEM_NOT_STRING = "steps_item_not_string"
    NOTES_NOT_LIST = "notes_not_list"
    NOTES_TOO_MANY = "notes_too_many"  # plus de 3 notes
    NOTES_ITEM_NOT_STRING = "notes_item_not_string"


class ForbiddenCharacterCause(StrEnum):
    """Sous-cause fermée d'un rejet ``forbidden_character`` : jamais le caractère lui-même.

    Un code par caractère de la liste interdite (20), puis une classe par catégorie Unicode des
    autres sites de rejet (9).
    """

    BACKTICK = "backtick"
    BACKSLASH = "backslash"
    LESS_THAN = "less_than"
    GREATER_THAN = "greater_than"
    LEFT_BRACE = "left_brace"
    RIGHT_BRACE = "right_brace"
    LEFT_BRACKET = "left_bracket"
    RIGHT_BRACKET = "right_bracket"
    PIPE = "pipe"
    DOLLAR = "dollar"
    CARET = "caret"
    TILDE = "tilde"
    AT_SIGN = "at_sign"
    EQUALS = "equals"
    HASH = "hash"
    ASTERISK = "asterisk"
    UNDERSCORE = "underscore"
    SLASH = "slash"
    AMPERSAND = "ampersand"
    PLUS = "plus"
    CONTROL = "control"
    FORMAT = "format"  # bidi, largeur nulle...
    PRIVATE_SURROGATE_UNASSIGNED = "private_surrogate_unassigned"
    MARK = "mark"
    SYMBOL = "symbol"
    OTHER_NUMBER = "other_number"
    LINE_OR_PARAGRAPH_SEPARATOR = "line_or_paragraph_separator"
    CONNECTOR_PUNCTUATION = "connector_punctuation"
    NON_ASCII_PUNCTUATION = "non_ascii_punctuation"


_REJECTION_LABELS = {
    Rejection.EMPTY: "empty output",
    Rejection.TOO_LARGE: "output too large",
    Rejection.NOT_JSON: "invalid JSON",
    Rejection.DUPLICATE_KEY: "duplicate key",
    Rejection.NOT_OBJECT: "the output is not a JSON object",
    Rejection.BAD_FIELDS: "invalid fields",
    Rejection.BAD_TEXT: "invalid text",
    Rejection.FORBIDDEN_CHARACTER: "forbidden character",
    Rejection.FORBIDDEN_SCRIPT: "character outside the Latin alphabet or not ASCII",
    Rejection.ENCODED_BLOB: "encoded content",
    Rejection.NEW_TECHNICAL_TOKEN: "technical element missing from the allowed data",
    Rejection.PROMPT_LEAK: "instructions repeated",
    Rejection.FIELD_NAME_STEP: "step equal to a field name",
}


class OutputRejectedError(AIError):
    """Sortie du modèle rejetée en entier (jamais réparée). Le message n'en cite aucun extrait."""

    def __init__(
        self,
        reason: Rejection,
        detail: BadFieldsCause | ForbiddenCharacterCause | None = None,
        count: int | None = None,
    ) -> None:
        # Le message ne dépend que du code : ni la sous-cause ni le nombre n'y figurent.
        super().__init__(f"AI output rejected: {_REJECTION_LABELS[reason]}.")
        self.reason = reason
        self.detail = detail  # seulement pour bad_fields et forbidden_character
        self.count = count  # nombre d'éléments observé, seulement au-delà d'une borne


@dataclass(frozen=True, slots=True)
class Prompt:
    """Messages à envoyer à un modèle : consignes fixes, puis données délimitées."""

    system: str
    user: str


@dataclass(frozen=True, slots=True)
class AdaptedText:
    """Texte adapté et validé : de la prose seulement ; les extraits restent ceux de la base."""

    summary: str
    steps: tuple[str, ...]
    notes: tuple[str, ...]


def _clean_text(value: object, *, name: str, limit: int, multiline: bool = False) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise UnsafeInputError(f'Invalid field "{name}".')
    allowed = _ALLOWED_CONTROLS if multiline else frozenset()
    for character in value:
        if unicodedata.category(character)[0] == "C" and character not in allowed:
            raise UnsafeInputError(f'Invalid field "{name}".')
    return value


@dataclass(frozen=True, slots=True)
class AdaptationRequest:
    """Données autorisées pour adapter une remédiation validée. Construire avec ``create``."""

    component: str
    version: str | None
    entry_id: str
    title: str
    summary: str
    steps: tuple[str, ...]
    fixed_in: tuple[str, ...]
    language: Language
    platform: Platform | None

    @classmethod
    def create(
        cls,
        *,
        component: str,
        version: str | None,
        entry_id: str,
        title: str,
        summary: str,
        steps: Sequence[str],
        fixed_in: Sequence[str] = (),
        language: Language = "en",
        platform: Platform | None = None,
    ) -> "AdaptationRequest":
        if not isinstance(component, str) or _COMPONENT.fullmatch(component) is None:
            raise UnsafeInputError("Invalid component name.")
        if version is not None and (
            not isinstance(version, str) or _VERSION.fullmatch(version) is None
        ):
            raise UnsafeInputError("Invalid version.")
        if not isinstance(entry_id, str) or _ENTRY_ID.fullmatch(entry_id) is None:
            raise UnsafeInputError("Invalid entry identifier.")
        if language not in ("fr", "en"):
            raise UnsafeInputError("Invalid language.")
        if platform is not None and not isinstance(platform, Platform):
            raise UnsafeInputError("Invalid platform.")
        if not steps or len(steps) > MAX_STEPS or len(fixed_in) > MAX_FIXED_IN:
            raise UnsafeInputError("Invalid steps or fixed versions.")
        if any(not isinstance(item, str) or _VERSION.fullmatch(item) is None for item in fixed_in):
            raise UnsafeInputError("Invalid fixed version.")
        return cls(
            component=component,
            version=version,
            entry_id=entry_id,
            title=_clean_text(title, name="title", limit=MAX_TITLE),
            summary=_clean_text(summary, name="summary", limit=MAX_SUMMARY, multiline=True),
            steps=tuple(_clean_text(item, name="step", limit=MAX_STEP) for item in steps),
            fixed_in=tuple(fixed_in),
            language=language,
            platform=platform,
        )

    @classmethod
    def from_remediation(
        cls,
        remediation: Remediation,
        component: Component,
        *,
        language: Language = "en",
        platform: Platform | None = None,
    ) -> "AdaptationRequest":
        """Depuis une remédiation validée de CVE ou de composant ; jamais sans entrée de la base.

        Les résultats « aucune remédiation », les expositions de configuration, les références
        (URL), les extraits de configuration et les mises en garde ne sont jamais transmis.
        """
        if (
            not remediation.available
            or remediation.entry_id is None
            or remediation.title is None
            or remediation.match not in {RemediationMatch.CVE, RemediationMatch.COMPONENT}
        ):
            raise UnsafeInputError("No validated CVE or component remediation to adapt.")
        return cls.create(
            component=component.name,
            version=component.version,
            entry_id=remediation.entry_id,
            title=remediation.title,
            summary=remediation.summary,
            steps=remediation.steps,
            fixed_in=remediation.fixed_in,
            language=language,
            platform=platform,
        )

    def allowed_text(self) -> tuple[str, ...]:
        """Tout le texte autorisé : aucun élément technique de la sortie ne peut en sortir."""
        parts = [self.component, self.entry_id, self.title, self.summary, *self.steps]
        parts.extend(self.fixed_in)
        if self.version is not None:
            parts.append(self.version)
        if self.platform is not None:
            parts.append(self.platform.value)
        return tuple(parts)
