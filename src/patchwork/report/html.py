"""Rendu HTML du rapport : page autonome, sans script ni ressource externe.

L'échappement automatique de Jinja2 est activé explicitement pour toutes les valeurs : aucun
filtre ni type de désactivation de l'échappement n'est utilisé. Before that, ``finalize`` removes
the control characters of each text, as in the two other formats. Seuls les liens validés
(références HTTPS de la base, liens NVD construits depuis un identifiant de CVE valide) sont
cliquables. Une politique CSP restrictive n'autorise que la feuille de style intégrée,
identifiée par son empreinte SHA-256.
"""

import base64
import hashlib
import re
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined

from patchwork.report.model import Report
from patchwork.report.sanitize import remove_controls
from patchwork.report.view import build_view

TEMPLATE = "report.html.j2"
_STYLE = re.compile(r"<style>(.*?)</style>", re.DOTALL)


def _finalize(value: Any) -> Any:
    return remove_controls(value, keep_newlines=True) if isinstance(value, str) else value


def _environment() -> Environment:
    return Environment(
        loader=PackageLoader("patchwork.report", "templates"),
        autoescape=True,
        finalize=_finalize,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )


def content_security_policy(environment: Environment) -> str:
    """Politique CSP : tout est interdit, sauf la feuille de style intégrée (empreinte SHA-256)."""
    source = environment.loader.get_source(environment, TEMPLATE)[0]  # type: ignore[union-attr]
    # Jinja normalise les fins de ligne du gabarit (CRLF d'une copie Windows -> LF) : l'empreinte
    # doit porter sur le texte réellement produit.
    normalized = source.replace("\r\n", "\n").replace("\r", "\n")
    match = _STYLE.search(normalized)
    if match is None:
        raise RuntimeError("The embedded style sheet was not found in the template.")
    digest = base64.b64encode(hashlib.sha256(match.group(1).encode("utf-8")).digest()).decode()
    return (
        "default-src 'none'; "
        f"style-src 'sha256-{digest}'; "
        "img-src 'none'; script-src 'none'; connect-src 'none'; font-src 'none'; "
        "frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'"
    )


def render_html(report: Report) -> str:
    environment = _environment()
    template = environment.get_template(TEMPLATE)
    text = template.render(r=build_view(report), csp=content_security_policy(environment))
    return text.rstrip("\n") + "\n"


def write_html(report: Report, path: Path) -> None:
    path.write_bytes(render_html(report).encode("utf-8"))
