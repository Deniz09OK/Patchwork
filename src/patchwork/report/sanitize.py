"""Nettoyage des données issues de la cible avant leur écriture dans un rapport.

Les rapports ne contiennent ni paramètres de requête (ils portent souvent des jetons), ni
identifiants dans les URL, ni valeur ressemblant à un secret. Les valeurs de cookies ne sont
jamais collectées : seuls leurs noms et attributs de sécurité le sont.
"""

import re
from urllib.parse import urlsplit, urlunsplit

MASK = "[masked]"

_URL_IN_TEXT = re.compile(r"(https?://[^\s\"'<>]+)")
_SECRET_LIKE = re.compile(r"[A-Za-z0-9_\-+=]{32,}")


def sanitize_url(value: str) -> str:
    """Retire identifiants, paramètres de requête et fragment d'une URL absolue ou relative."""
    try:
        parts = urlsplit(value)
    except ValueError:
        return re.split(r"[?#]", value, maxsplit=1)[0]
    if not parts.scheme and not parts.netloc:
        return re.split(r"[?#]", value, maxsplit=1)[0]
    netloc = parts.netloc.rpartition("@")[2]
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def sanitize_text(value: str) -> str:
    """Nettoie les URL d'un texte libre et masque les suites ressemblant à un secret."""
    pieces = _URL_IN_TEXT.split(value)
    for index, piece in enumerate(pieces):
        pieces[index] = sanitize_url(piece) if index % 2 else _SECRET_LIKE.sub(MASK, piece)
    return "".join(pieces)
