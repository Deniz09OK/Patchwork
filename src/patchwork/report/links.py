"""Validation des liens autorisés dans les rapports.

Seuls deux types de liens sont cliquables : les références HTTPS validées de la base de
remédiation et les liens NVD construits à partir d'un identifiant de CVE validé. Les URL issues de
la cible ne sont jamais des liens : elles sont affichées comme du texte.
"""

import re
from urllib.parse import urlsplit

_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
# Caractères d'URL sûrs dans une destination de lien Markdown et dans un attribut HTML : ni
# espace, ni guillemet, ni parenthèse, ni chevron, ni barre oblique inverse ni accent grave.
_SAFE_URL = re.compile(r"^https://[A-Za-z0-9\-._~:/?#@%&=+,;$!*']+$")
NVD_BASE = "https://nvd.nist.gov/vuln/detail/"


def safe_https_url(value: str) -> str | None:
    """Retourne l'URL si elle est HTTPS, sans identifiants ni caractère risqué ; sinon None."""
    if not _SAFE_URL.fullmatch(value):
        return None
    parts = urlsplit(value)
    if not parts.hostname or parts.username is not None or parts.password is not None:
        return None
    return value


def nvd_url(cve_id: str) -> str | None:
    """Lien NVD d'une CVE, construit uniquement depuis un identifiant validé."""
    if _CVE_ID.fullmatch(cve_id) is None:
        return None
    return f"{NVD_BASE}{cve_id}"
