"""Masquage des secrets pour les prompts, les erreurs et les journaux de la couche IA.

Le prompt est déjà construit à partir de champs autorisés ; ce masquage est une seconde ligne de
défense, et il protège aussi tout texte qui finirait dans une erreur ou un journal. Il masque : les
identifiants et paramètres des URL, les en-têtes d'autorisation et de cookies, les paires
« clé=valeur » à nom sensible, les jetons connus (JWT, clés d'API usuelles) et toute longue suite
ressemblant à un secret (dont le jeton de propriété et les empreintes complètes).
"""

import logging
import re

MASK = "[masked]"

# An expression that starts with a long run of characters only tries it from its first character,
# with "(?<!…)", and does not try it again when it fails, with "(?>…)" and "++": the time follows
# the length of the text. What precedes the first word boundary of the run stays as it is.
_URL = re.compile(
    r"(?i)(?<![a-z0-9+.-])((?>[a-z0-9+.-]*?\b(?=[a-z])))([a-z0-9+.-]++://[^\s\"'<>]+)"
)
_HEADER = re.compile(
    r"(?im)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:\s*[^\r\n]*"
)
_SENSITIVE_PAIR = re.compile(
    r"(?i)(?<![a-z0-9_.-])((?>[a-z0-9_.-]*?\b)"
    r"(?=[a-z0-9_.-]*?(?:token|secret|passw(?:or)?d|passwd|api[_-]?key|apikey|session|"
    r"sessid|cookie|auth|credential|signature|bearer|jwt))[a-z0-9_.-]++)"
    r"\s*+[=:]\s*+[^\s,;&\"']+"
)
_JWT = re.compile(
    r"(?<![A-Za-z0-9_-])((?>[A-Za-z0-9_-]*?\b(?=eyJ)))"
    r"eyJ[A-Za-z0-9_-]{5,}+\.[A-Za-z0-9_-]{5,}+\.[A-Za-z0-9_-]*"
)
_KNOWN_TOKEN = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{20,}|xox[abprs]-[0-9A-Za-z-]{10,})"
)
_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}")
_LONG_SECRET = re.compile(r"[A-Za-z0-9_+/=-]{32,}")
_HEX = re.compile(r"\b[0-9a-fA-F]{16,}\b")


def _mask_url(match: re.Match[str]) -> str:
    """Garde schéma, hôte et chemin ; retire identifiants, paramètres et fragment."""
    before, value = match.groups()
    scheme, separator, rest = value.partition("://")
    authority, slash, path = rest.partition("/")
    authority = authority.rpartition("@")[2]
    path = re.split(r"[?#]", slash + path, maxsplit=1)[0] if slash else ""
    cleaned = re.split(r"[?#]", authority, maxsplit=1)[0]
    return f"{before}{scheme}{separator}{cleaned}{path}"


def redact(text: str) -> str:
    """Masque les secrets d'un texte libre. Idempotent : redact(redact(x)) == redact(x)."""
    text = _HEADER.sub(lambda match: f"{match.group(1)}: {MASK}", text)
    text = _URL.sub(_mask_url, text)
    text = _BEARER.sub(f"Bearer {MASK}", text)
    text = _JWT.sub(lambda match: f"{match.group(1)}{MASK}", text)
    text = _KNOWN_TOKEN.sub(MASK, text)
    text = _SENSITIVE_PAIR.sub(lambda match: f"{match.group(1)}={MASK}", text)
    text = _HEX.sub(MASK, text)
    return _LONG_SECRET.sub(MASK, text)


class RedactingFilter(logging.Filter):
    """Filtre de journalisation : masque le message et ses arguments avant toute écriture."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = None
        return True


LOGGER = logging.getLogger("patchwork.ai")
LOGGER.addFilter(RedactingFilter())
