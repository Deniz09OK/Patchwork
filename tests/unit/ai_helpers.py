"""Données communes aux tests de la couche IA (aucun fournisseur, aucun réseau)."""

import json

from patchwork.ai.types import AdaptationRequest, Platform

REQUEST = AdaptationRequest.create(
    component="apache",
    version="2.4.49",
    entry_id="CVE-2021-41773",
    title="Traversée de chemin dans Apache 2.4.49",
    summary=(
        "Apache 2.4.49 permet de lire des fichiers hors de la racine du site. "
        "La version 2.4.51 corrige CVE-2021-41773."
    ),
    steps=(
        "Mettre à jour Apache vers la version 2.4.51 ou supérieure.",
        "Redémarrer le service après la mise à jour.",
    ),
    fixed_in=("2.4.51",),
    language="fr",
)
ENGLISH = AdaptationRequest.create(
    component="nginx",
    version=None,
    entry_id="nginx-lt-1-20-1",
    title="nginx before 1.20.1",
    summary="The rule covers CVE-2021-23017. Fixed in 1.20.1.",
    steps=("Upgrade nginx to 1.20.1 or later.",),
    fixed_in=("1.20.1",),
    language="en",
    platform=Platform.DEBIAN,
)

VALID = {
    "summary": (
        "Apache 2.4.49 est vulnérable à CVE-2021-41773 ; la version 2.4.51 corrige le défaut."
    ),
    "steps": [
        "Mettre à jour Apache vers la version 2.4.51 ou supérieure, puis redémarrer le service.",
        "Vérifier ensuite que le site répond normalement.",
    ],
    "notes": ["Cette adaptation est un texte généré : relire avant d'appliquer."],
}


def raw(document: object) -> str:
    return json.dumps(document, ensure_ascii=False)
