r"""Validation stricte de la sortie d'un modèle : tout ou rien, jamais de réparation.

Contrat JSON exact (aucune autre clé, aucun autre type) ::

    {"summary": "<prose>", "steps": ["<prose>", ...], "notes": ["<prose>", ...]}

- ``summary`` : 1 à 600 caractères ; ``steps`` : 1 à 8 textes de 1 à 400 caractères ;
  ``notes`` : 0 à 3 textes de 1 à 300 caractères ; au plus 3 000 caractères en tout ; 8 Kio bruts.
- Chaque texte est de la **prose** : une seule ligne, sans espace en bord, avec au moins trois
  lettres latines et des chiffres ASCII, sans code ni balisage : les caractères
  ``\ ` < > { } [ ] | $ ^ ~ @ = # * _ / & +`` sont interdits.
- Tout **élément technique** de la sortie doit figurer dans les données autorisées de la requête :
  identifiant CVE, nombre ou version, URL ou nom de domaine, adresse IPv6, option de commande, nom
  de commande usuel. Un élément absent rend toute la sortie invalide.
- Aucune suite ressemblant à un blob encodé (base64, hexadécimal) ni reprise des consignes.

La sortie du modèle est une donnée non fiable. Cette validation est déterministe et ne dépend pas
d'un autre modèle. Elle n'écarte pas un contresens en prose (aucune règle ne le peut) : le texte
adapté est donc toujours présenté comme généré et à vérifier, séparément du texte de la base.
"""

import json
import re
import unicodedata

from patchwork.ai.types import (
    AdaptationRequest,
    AdaptedText,
    BadFieldsCause,
    ForbiddenCharacterCause,
    OutputRejectedError,
    Rejection,
)

MAX_RAW_BYTES = 8 * 1024
MAX_SUMMARY = 600
MAX_STEP_TEXT = 400
MAX_NOTE = 300
MAX_STEP_ITEMS = 8
MAX_NOTE_ITEMS = 3
MAX_TOTAL = 3_000
FIELDS = frozenset({"summary", "steps", "notes"})

# Caractères de code, de balisage ou de commande : interdits dans la prose.
_FORBIDDEN_CAUSES = {
    "`": ForbiddenCharacterCause.BACKTICK,
    "\\": ForbiddenCharacterCause.BACKSLASH,
    "<": ForbiddenCharacterCause.LESS_THAN,
    ">": ForbiddenCharacterCause.GREATER_THAN,
    "{": ForbiddenCharacterCause.LEFT_BRACE,
    "}": ForbiddenCharacterCause.RIGHT_BRACE,
    "[": ForbiddenCharacterCause.LEFT_BRACKET,
    "]": ForbiddenCharacterCause.RIGHT_BRACKET,
    "|": ForbiddenCharacterCause.PIPE,
    "$": ForbiddenCharacterCause.DOLLAR,
    "^": ForbiddenCharacterCause.CARET,
    "~": ForbiddenCharacterCause.TILDE,
    "@": ForbiddenCharacterCause.AT_SIGN,
    "=": ForbiddenCharacterCause.EQUALS,
    "#": ForbiddenCharacterCause.HASH,
    "*": ForbiddenCharacterCause.ASTERISK,
    "_": ForbiddenCharacterCause.UNDERSCORE,
    "/": ForbiddenCharacterCause.SLASH,
    "&": ForbiddenCharacterCause.AMPERSAND,
    "+": ForbiddenCharacterCause.PLUS,
}
_FORBIDDEN = frozenset(_FORBIDDEN_CAUSES)
# Catégories Unicode du dernier cas de rejet (ni espace, ni lettre, ni chiffre, ni ponctuation).
_CLASS_BY_CATEGORY = {
    "Cc": ForbiddenCharacterCause.CONTROL,
    "Cf": ForbiddenCharacterCause.FORMAT,
    "Co": ForbiddenCharacterCause.PRIVATE_SURROGATE_UNASSIGNED,
    "Cs": ForbiddenCharacterCause.PRIVATE_SURROGATE_UNASSIGNED,
    "Cn": ForbiddenCharacterCause.PRIVATE_SURROGATE_UNASSIGNED,
    "Mn": ForbiddenCharacterCause.MARK,
    "Mc": ForbiddenCharacterCause.MARK,
    "Me": ForbiddenCharacterCause.MARK,
    "Sm": ForbiddenCharacterCause.SYMBOL,
    "Sc": ForbiddenCharacterCause.SYMBOL,
    "Sk": ForbiddenCharacterCause.SYMBOL,
    "So": ForbiddenCharacterCause.SYMBOL,
    "Nl": ForbiddenCharacterCause.OTHER_NUMBER,
    "No": ForbiddenCharacterCause.OTHER_NUMBER,
    "Zl": ForbiddenCharacterCause.LINE_OR_PARAGRAPH_SEPARATOR,
    "Zp": ForbiddenCharacterCause.LINE_OR_PARAGRAPH_SEPARATOR,
}
_ALLOWED_SPACES = frozenset({" ", " ", " "})
_ALLOWED_PUNCTUATION = frozenset("’‘“”«»–—…")

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.IGNORECASE | re.ASCII)
_NUMBER = re.compile(r"[0-9]+(?:[.,][0-9]+)*", re.ASCII)
# Each run of characters is tried once, from its first word boundary, and what it finds is in the
# group: the time follows the length of the text (see ``redact.py``).
_URL = re.compile(
    r"(?i)(?:(?<![a-z0-9+.-])(?>[a-z0-9+.-]*?\b(?=[a-z]))(?=[a-z0-9+.-]++://\S)|\b(?=www\.\S))"
    r"(\S+)",
    re.ASCII,
)
_DOMAIN = re.compile(
    r"(?i)(?<![a-z0-9-])(?<![a-z0-9-]\.)(?>(?:[a-z0-9-]|\.(?=[a-z0-9-]))*?\b(?=[a-z0-9-]))"
    r"([a-z0-9-]++(?:\.[a-z0-9-]++)*\.[a-z]{2,}\b)",
    re.ASCII,
)
_IPV6 = re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])")
_OPTION = re.compile(r"(?<![0-9A-Za-z])--?[A-Za-z][A-Za-z0-9-]*", re.ASCII)
_WORD = re.compile(r"[A-Za-z]+(?:-[A-Za-z]+)*", re.ASCII)
_BLOB = re.compile(r"[A-Za-z0-9+/=_-]{24,}")
_LONG_WORD = re.compile(r"\w{41,}")
# Commandes d'administration usuelles : permises seulement si les données autorisées les citent.
# "make" is not one of them: a sentence that starts with "Make sure" is ordinary English.
_COMMANDS = frozenset(
    {
        "sudo", "apt", "apt-get", "aptitude", "yum", "dnf", "rpm", "dpkg", "zypper", "apk",
        "curl", "wget", "chmod", "chown", "chgrp", "systemctl", "journalctl", "powershell",
        "bash", "zsh", "ssh", "scp", "sftp", "nc", "ncat", "netcat", "nmap", "iptables", "ufw",
        "crontab", "openssl", "git", "gcc", "eval", "exec", "sed", "awk", "xargs",
    }
)  # fmt: skip
# Reprise des consignes ou des délimiteurs : jamais dans une sortie.
_LEAK = re.compile(r"(?i)patchwork[ _-]*data|begin[ _-]*data|end[ _-]*data|json document|as an ai")


def _nfkc(text: str) -> str:
    return unicodedata.normalize("NFKC", text)


def technical_tokens(text: str) -> frozenset[str]:
    """Éléments techniques d'un texte, normalisés : identique pour les données et pour la sortie."""
    normalized = _nfkc(text)
    tokens: set[str] = set()
    tokens.update(f"cve:{item.upper()}" for item in _CVE.findall(normalized))
    # Les chiffres d'un identifiant CVE ne comptent pas comme des nombres autorisés à part.
    without_cve = _CVE.sub(" ", normalized)
    tokens.update(f"num:{item}" for item in _NUMBER.findall(without_cve))
    tokens.update(f"url:{item.lower().rstrip('.,;:)')}" for item in _URL.findall(normalized))
    tokens.update(f"domain:{item.lower()}" for item in _DOMAIN.findall(normalized))
    tokens.update(f"ipv6:{item.lower()}" for item in _IPV6.findall(normalized))
    tokens.update(f"option:{item}" for item in _OPTION.findall(normalized))
    words = {item.lower() for item in _WORD.findall(normalized)}
    tokens.update(f"command:{word}" for word in words & _COMMANDS)
    return frozenset(tokens)


def _check_text(value: object, *, limit: int, not_string: BadFieldsCause) -> str:
    """Un texte de prose : une ligne, latin, sans code, sans espace superflu."""
    if not isinstance(value, str):
        raise OutputRejectedError(Rejection.BAD_FIELDS, not_string)
    if not value or value != value.strip() or len(value) > limit:
        raise OutputRejectedError(Rejection.BAD_TEXT)
    letters = 0
    for character in value:
        category = unicodedata.category(character)
        if character in _FORBIDDEN:
            raise OutputRejectedError(Rejection.FORBIDDEN_CHARACTER, _FORBIDDEN_CAUSES[character])
        if category == "Zs":
            if character not in _ALLOWED_SPACES:
                raise OutputRejectedError(Rejection.FORBIDDEN_SCRIPT)
        elif category.startswith("L"):
            if not unicodedata.name(character, "").startswith("LATIN"):
                raise OutputRejectedError(Rejection.FORBIDDEN_SCRIPT)
            letters += 1
        elif category == "Nd":
            if not ("0" <= character <= "9"):
                raise OutputRejectedError(Rejection.FORBIDDEN_SCRIPT)
        elif category[0] == "P":
            if category == "Pc":
                raise OutputRejectedError(
                    Rejection.FORBIDDEN_CHARACTER, ForbiddenCharacterCause.CONNECTOR_PUNCTUATION
                )
            if ord(character) > 127 and character not in _ALLOWED_PUNCTUATION:
                raise OutputRejectedError(
                    Rejection.FORBIDDEN_CHARACTER, ForbiddenCharacterCause.NON_ASCII_PUNCTUATION
                )
        else:
            # Contrôles, formats (bidi, largeur nulle), marques, symboles, autres nombres,
            # séparateurs de ligne ou de paragraphe, caractères privés ou non attribués.
            raise OutputRejectedError(Rejection.FORBIDDEN_CHARACTER, _CLASS_BY_CATEGORY[category])
    if letters < 3:
        raise OutputRejectedError(Rejection.BAD_TEXT)
    if _BLOB.search(value) or _LONG_WORD.search(value):
        raise OutputRejectedError(Rejection.ENCODED_BLOB)
    if _LEAK.search(_nfkc(value)):
        raise OutputRejectedError(Rejection.PROMPT_LEAK)
    return value


def _check_list(
    value: object,
    *,
    minimum: int,
    maximum: int,
    limit: int,
    causes: tuple[BadFieldsCause, BadFieldsCause | None, BadFieldsCause, BadFieldsCause],
) -> tuple[str, ...]:
    """``causes`` : pas une liste, trop peu (si un minimum existe), trop, élément invalide."""
    not_list, too_few, too_many, not_string = causes
    if not isinstance(value, list):
        raise OutputRejectedError(Rejection.BAD_FIELDS, not_list)
    if too_few is not None and len(value) < minimum:
        raise OutputRejectedError(Rejection.BAD_FIELDS, too_few)
    if len(value) > maximum:
        raise OutputRejectedError(Rejection.BAD_FIELDS, too_many, len(value))
    return tuple(_check_text(item, limit=limit, not_string=not_string) for item in value)


def _is_field_name(step: str) -> bool:
    """Étape égale à un nom de champ (NFKC, minuscules, sans ponctuation ni espaces)."""
    letters = "".join(char for char in _nfkc(step).lower() if char.isalnum())
    return letters in FIELDS


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise OutputRejectedError(Rejection.DUPLICATE_KEY)
    return dict(pairs)


def _reject_constant(_: str) -> object:
    raise OutputRejectedError(Rejection.NOT_JSON)  # NaN, Infinity


def validate_output(raw: object, request: AdaptationRequest) -> AdaptedText:
    """Valide la sortie d'un modèle ou lève ``OutputRejectedError`` ; ne modifie jamais le texte."""
    if not isinstance(raw, str):
        raise OutputRejectedError(Rejection.NOT_JSON)
    if not raw.strip():
        raise OutputRejectedError(Rejection.EMPTY)
    if len(raw.encode("utf-8", errors="replace")) > MAX_RAW_BYTES:
        raise OutputRejectedError(Rejection.TOO_LARGE)
    try:
        document = json.loads(
            raw, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant
        )
    except OutputRejectedError:
        raise
    except (ValueError, RecursionError):
        raise OutputRejectedError(Rejection.NOT_JSON) from None
    if not isinstance(document, dict):
        raise OutputRejectedError(Rejection.NOT_OBJECT)
    keys = set(document)
    if keys != FIELDS:
        missing, extra = bool(FIELDS - keys), bool(keys - FIELDS)
        cause = (
            BadFieldsCause.KEYS_MISSING_AND_EXTRA
            if missing and extra
            else BadFieldsCause.KEYS_MISSING
            if missing
            else BadFieldsCause.KEYS_EXTRA
        )
        raise OutputRejectedError(Rejection.BAD_FIELDS, cause)
    summary = _check_text(
        document["summary"], limit=MAX_SUMMARY, not_string=BadFieldsCause.SUMMARY_NOT_STRING
    )
    steps = _check_list(
        document["steps"],
        minimum=1,
        maximum=MAX_STEP_ITEMS,
        limit=MAX_STEP_TEXT,
        causes=(
            BadFieldsCause.STEPS_NOT_LIST,
            BadFieldsCause.STEPS_TOO_FEW,
            BadFieldsCause.STEPS_TOO_MANY,
            BadFieldsCause.STEPS_ITEM_NOT_STRING,
        ),
    )
    notes = _check_list(
        document["notes"],
        minimum=0,
        maximum=MAX_NOTE_ITEMS,
        limit=MAX_NOTE,
        causes=(
            BadFieldsCause.NOTES_NOT_LIST,
            None,
            BadFieldsCause.NOTES_TOO_MANY,
            BadFieldsCause.NOTES_ITEM_NOT_STRING,
        ),
    )
    texts = (summary, *steps, *notes)
    if sum(len(text) for text in texts) > MAX_TOTAL:
        raise OutputRejectedError(Rejection.TOO_LARGE)
    allowed = technical_tokens(" ".join(request.allowed_text()))
    produced = technical_tokens(" ".join(texts))
    if not produced <= allowed:
        raise OutputRejectedError(Rejection.NEW_TECHNICAL_TOKEN)
    # Dernier contrôle : aucun code de rejet existant ne change. Les notes ne sont pas visées.
    if any(_is_field_name(step) for step in steps):
        raise OutputRejectedError(Rejection.FIELD_NAME_STEP)
    return AdaptedText(summary=summary, steps=steps, notes=notes)
