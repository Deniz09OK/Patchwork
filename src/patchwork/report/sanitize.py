"""Nettoyage des données issues de la cible avant leur écriture dans un rapport.

An address loses its credentials, its parameters and its fragment, which often hold a token, but
it keeps its path. Outside the addresses, a run of 32 characters or more is masked. Les valeurs
de cookies ne sont jamais collectées : seuls leurs noms et attributs de sécurité le sont.

``remove_controls`` is the cleaning of the three formats, applied to every text at rendering.
"""

import re
import unicodedata
from urllib.parse import urlsplit, urlunsplit

from patchwork.addresses import check_host

MASK = "[masked]"
#: The target chooses the length of a text: only its beginning is cleaned, then shown.
MAX_TEXT_LENGTH = 8000

_URL_IN_TEXT = re.compile(r"(https?://[^\s\"'<>]+)")
_CREDENTIALS = re.compile(r"(?<=://)[^/?#]*@")
_SECRET_LIKE = re.compile(r"[A-Za-z0-9_\-+=]{32,}")
# What a cut must not split. A secret is recognized by its length: it goes on after the cut. The
# credentials of an address are recognized by the "@" that ends them: without it, they are masked.
_REST_OF_SECRET = re.compile(r"[A-Za-z0-9_\-+=]{0,32}")
_CUT_HOST = re.compile(r"(?<=://)[^\s\"'<>/?#]+\Z")
#: Control and format characters (some of them reverse the text), surrogates, private use, and
#: the separators of lines and paragraphs.
_REMOVED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})


def remove_controls(text: str, *, keep_newlines: bool = False) -> str:
    """Replaces by a space each character that is not shown but can change what is shown.

    ``keep_newlines`` keeps the tabulations and the ends of lines, all written ``\\n``.
    """
    if text.isprintable():  # much faster, and true for almost every text
        return text
    kept = ""
    if keep_newlines:
        kept = "\n\t"
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(
        " "
        if character not in kept and unicodedata.category(character) in _REMOVED_CATEGORIES
        else character
        for character in text
    )


def sanitize_url(value: str) -> str:
    """Retire identifiants, paramètres de requête et fragment d'une URL absolue ou relative."""
    try:
        check_host(value)
        parts = urlsplit(value)
    except ValueError:
        return _CREDENTIALS.sub("", re.split(r"[?#]", value, maxsplit=1)[0])
    if not parts.scheme and not parts.netloc:
        return re.split(r"[?#]", value, maxsplit=1)[0]
    netloc = parts.netloc.rpartition("@")[2]
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def sanitize_text(value: str) -> str:
    """Nettoie les URL d'un texte libre et masque les suites ressemblant à un secret."""
    pieces = _URL_IN_TEXT.split(_beginning(value))
    for index, piece in enumerate(pieces):
        pieces[index] = sanitize_url(piece) if index % 2 else _SECRET_LIKE.sub(MASK, piece)
    return "".join(pieces)


def _beginning(text: str) -> str:
    """The first characters of a long text. The cut does not reveal the half of a secret."""
    rest = _REST_OF_SECRET.match(text, MAX_TEXT_LENGTH)
    if rest is None or rest.end() == len(text):
        return text
    return _CUT_HOST.sub(MASK, text[: rest.end()])
