"""Catalogue fermé des sondes actives et forme de leurs réponses.

Ce module ne contient aucun code réseau : il peut être importé par l'interprétation locale des
réponses sans qu'elle puisse atteindre le client qui contacte la cible.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType

#: Budget global de requêtes pour l'ensemble des sondes d'un scan, nouvelles tentatives comprises.
MAX_PROBE_REQUESTS = 12


class ProbeId(StrEnum):
    """Les seules sondes possibles. Ajouter une sonde exige de modifier ce catalogue."""

    GIT_HEAD = "git-head"
    SERVER_STATUS = "server-status"
    DIRECTORY_LISTING = "directory-listing"


#: Catalogue fermé : identifiant -> chemin fixe, sans query string.
PROBE_PATHS: Mapping[ProbeId, str] = MappingProxyType(
    {
        ProbeId.GIT_HEAD: "/.git/HEAD",
        ProbeId.SERVER_STATUS: "/server-status",
        ProbeId.DIRECTORY_LISTING: "/",
    }
)


@dataclass(frozen=True, slots=True)
class ProbeResponse:
    """Réponse brute d'une sonde, non interprétée.

    ``content`` fait 4 Kio au plus ; ``headers`` a des noms en minuscules ; ``truncated`` indique
    que le corps n'est pas entier : coupé à la limite, ou données compressées sans leur fin.
    """

    probe_id: ProbeId
    status_code: int
    headers: Mapping[str, str]
    content: bytes
    truncated: bool
