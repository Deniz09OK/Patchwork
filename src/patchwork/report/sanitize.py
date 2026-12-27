"""Nettoyage des données issues de la cible avant leur écriture dans un rapport.

Les rapports ne contiennent ni paramètres de requête (ils portent souvent des jetons), ni
identifiants dans les URL, ni valeur ressemblant à un secret. Les valeurs de cookies ne sont
jamais collectées : seuls leurs noms et attributs de sécurité le sont.
"""

import re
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
