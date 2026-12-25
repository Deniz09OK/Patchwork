"""Rendu Markdown du rapport.

Tout texte issu de la cible, des CVE ou de la base est échappé par défaut : le moteur Jinja applique
``finalize`` à chaque expression, et seuls les fragments construits ici (code en ligne, bloc de
code, lien validé) en sont exemptés. Le texte externe ne peut donc ni créer de lien, d'image ou de
HTML, ni modifier la structure du rapport (titres, listes, blocs de code).
"""

import re
import unicodedata
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined

from patchwork.report.model import Report
from patchwork.report.view import build_view

_SPECIAL = re.compile(r"([\\`*_\[\]<>#|~!&$])")
# Liens et adresses que certains moteurs Markdown rendent cliquables sans syntaxe de lien.
# An address is only tried from its first character: the time follows the length of the text.
_AUTOLINK = re.compile(
    r"(?i)(?:https?://|www\.)\S+|(?<![\w.+-])(?:[\w.+-]++@[\w-]++(?:\.[\w-]++)++)++"
)
# Début de texte qui deviendrait une liste imbriquée ou un trait horizontal une fois placé derrière
# « - » ou « 1. » : un tiret ou un plus de tête, ou un nombre suivi de « . » ou « ) ».
_LEADING_MARKER = re.compile(r"^(?:[-+]|(\d{1,9})([.)])(?=\s|$))")
_BACKTICKS = re.compile(r"`+")
_INFO_STRING = re.compile(r"^[a-z][a-z0-9_-]*$")


class Fragment(str):
    """Texte Markdown construit par ce module : exempté de l'échappement automatique."""


def _clean(text: str, *, keep_newlines: bool = False) -> str:
    kept = []
    for character in text:
        category = unicodedata.category(character)
        if character in ("\n", "\t") and keep_newlines:
            kept.append(character)
        elif category in ("Cc", "Cf", "Cs", "Co") or character in (" ", " "):
            kept.append(" ")  # contrôles, formats (bidi) et séparateurs de ligne
        else:
            kept.append(character)
    return "".join(kept)


def inline_code(text: str) -> Fragment:
    """Code en ligne dont les délimiteurs sont plus longs que toute suite d'accents graves."""
    text = " ".join(_clean(text).split())
    if not text:
        return Fragment("")
    longest = max((len(run) for run in _BACKTICKS.findall(text)), default=0)
    fence = "`" * (longest + 1)
    # Un espace de part et d'autre n'est nécessaire que si le contenu touche un accent grave.
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return Fragment(f"{fence}{pad}{text}{pad}{fence}")


def escape_inline(text: str) -> str:
    """Échappe un texte externe pour une ligne Markdown, en une seule ligne."""
    text = " ".join(_clean(text).split())
    pieces: list[str] = []
    marker = _LEADING_MARKER.match(text)
    if marker is not None:
        # Le délimiteur est échappé (« 1\. », « \- ») : le texte reste du texte, pas une liste.
        head = marker.group(0)
        pieces.append(head[:-1] + "\\" + head[-1] if marker.group(1) else "\\" + head)
        text = text[marker.end() :]
    position = 0
    for match in _AUTOLINK.finditer(text):
        pieces.append(_SPECIAL.sub(r"\\\1", text[position : match.start()]))
        pieces.append(str(inline_code(match.group(0))))
        position = match.end()
    pieces.append(_SPECIAL.sub(r"\\\1", text[position:]))
    return "".join(pieces)


def code_block(code: str, language: str | None = None) -> Fragment:
    """Bloc de code dont la clôture est plus longue que toute suite d'accents graves du contenu."""
    body = _clean(code.replace("\r\n", "\n").replace("\r", "\n"), keep_newlines=True).rstrip("\n")
    longest = max((len(run) for run in _BACKTICKS.findall(body)), default=0)
    fence = "`" * max(3, longest + 1)
    info = language if language and _INFO_STRING.fullmatch(language) else ""
    return Fragment(f"{fence}{info}\n{body}\n{fence}\n")


def link(label: str, url: str | None) -> Fragment:
    """Lien Markdown pour une URL déjà validée par ``safe_https_url`` ; sinon du code en ligne."""
    if url is None:
        return inline_code(label)
    text = _SPECIAL.sub(r"\\\1", " ".join(_clean(label).split()))
    return Fragment(f"[{text}]({url})")


def _finalize(value: Any) -> str:
    if isinstance(value, Fragment):
        return str(value)
    if value is None:
        return ""
    return escape_inline(str(value))


def _environment() -> Environment:
    environment = Environment(
        loader=PackageLoader("patchwork.report", "templates"),
        autoescape=False,  # noqa: S701 - le Markdown n'est pas du HTML ; finalize échappe tout
        finalize=_finalize,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    environment.filters["code"] = inline_code
    environment.filters["block"] = code_block
    environment.filters["link"] = lambda reference: link(reference.label, reference.url)
    return environment


def render_markdown(report: Report) -> str:
    template = _environment().get_template("report.md.j2")
    text = template.render(r=build_view(report))
    lines = [line.rstrip() for line in text.splitlines()]
    return "\n".join(lines).strip("\n") + "\n"


def write_markdown(report: Report, path: Path) -> None:
    path.write_bytes(render_markdown(report).encode("utf-8"))
