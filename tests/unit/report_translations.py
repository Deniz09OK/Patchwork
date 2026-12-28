"""The fixed texts of the report data that were translated to English after version 3.

The frozen reference reports (versions 2 and 3) keep the French texts. A current report must be
equal to them except for these exact values, for the order of the CVEs, because those to be
verified are now the last ones, and for the list of the components that were not assessed, which now
gives all of them: nothing else may differ. The fallback warnings are a case apart:
they are fixed values of the published schema, so each version refuses those of the other one.
"""

from typing import Any

TRANSLATED_TEXTS = {
    (
        "La version indiquée corrige les avis cités ; elle ne garantit pas l'absence "
        "d'autres vulnérabilités."
    ): (
        "The indicated version fixes the cited advisories; it does not guarantee the "
        "absence of other vulnerabilities."
    ),
    (
        "Patchwork ne vérifie pas les correctifs installés : le numéro de version annoncé"
        " ne prouve pas l'état des correctifs."
    ): (
        "Patchwork does not check the installed fixes: the advertised version number does"
        " not prove the state of the fixes."
    ),
    (
        "Les distributions peuvent rétroporter des correctifs sans changer le numéro de "
        "version : vérifier l'état réel du paquet installé auprès de la distribution."
    ): (
        "Distributions can backport fixes without changing the version number: check the "
        "actual state of the installed package with the distribution."
    ),
    (
        "À vérifier manuellement avant application : la détection ou la corrélation n'est"
        " que « possible »."
    ): (
        "To be verified manually before applying: the detection or the correlation is "
        "rated only as possible."
    ),
    (
        "Pas encore de remédiation validée dans la base pour wordpress 5.8. Aucune "
        "remédiation n'est déduite ni inventée : consulter les avis du projet ou de "
        "l'éditeur."
    ): (
        "No validated remediation yet in the knowledge base for wordpress 5.8. No "
        "remediation is deduced or invented: consult the advisories of the project or of "
        "the vendor."
    ),
    ("[masqué] [masqué]"): ("[masked] [masked]"),
    (
        "Pas encore de remédiation validée dans la base pour hugo 0.120.0. Aucune "
        "remédiation n'est déduite ni inventée : consulter les avis du projet ou de "
        "l'éditeur."
    ): (
        "No validated remediation yet in the knowledge base for hugo 0.120.0. No "
        "remediation is deduced or invented: consult the advisories of the project or of "
        "the vendor."
    ),
    (
        "Pas encore de remédiation validée dans la base pour php. Aucune remédiation "
        "n'est déduite ni inventée : consulter les avis du projet ou de l'éditeur."
    ): (
        "No validated remediation yet in the knowledge base for php. No remediation is "
        "deduced or invented: consult the advisories of the project or of the vendor."
    ),
    (
        "Pas encore de remédiation validée dans la base pour CVE-2026-0003 sur wordpress "
        "5.8. Aucune remédiation n'est déduite ni inventée : consulter les avis du projet"
        " ou de l'éditeur."
    ): (
        "No validated remediation yet in the knowledge base for CVE-2026-0003 on "
        "wordpress 5.8. No remediation is deduced or invented: consult the advisories of "
        "the project or of the vendor."
    ),
    (
        "Cette règle de composant ne cite pas CVE-2099-0001 : la version indiquée corrige"
        " les avis cités (CVE-2026-0002) et ne garantit pas la correction de "
        "CVE-2099-0001."
    ): (
        "This component rule does not cite CVE-2099-0001: the indicated version fixes the"
        " cited advisories (CVE-2026-0002) and does not guarantee that CVE-2099-0001 is "
        "fixed."
    ),
    (
        "Les extraits sont des exemples minimaux inspirés de la documentation officielle,"
        " à adapter à votre configuration ; tester toute restriction d'accès sans couper "
        "le service. Une exposition observée ne prouve pas qu'elle a été exploitée."
    ): (
        "The snippets are minimal examples inspired by the official documentation, to be "
        "adapted to your configuration; test any access restriction without cutting off "
        "the service. An observed exposure does not prove that it was exploited."
    ),
}

# The five fallback warnings: version 3 -> version 4. Written in full, not read from the models.
FALLBACK_TEXTS = {
    (
        "Adaptation par IA ignorée : l'IA est désactivée ; le texte de la base est conservé."
    ): "AI adaptation skipped: AI is disabled; the knowledge-base text is kept.",
    (
        "Adaptation par IA ignorée : une donnée de l'entrée ne peut pas être envoyée au modèle ; "
        "le texte de la base est conservé."
    ): (
        "AI adaptation skipped: some data of the entry cannot be sent to the model; "
        "the knowledge-base text is kept."
    ),
    (
        "Adaptation par IA ignorée : le fournisseur d'IA est indisponible ou a répondu de façon "
        "invalide ; le texte de la base est conservé."
    ): (
        "AI adaptation skipped: the AI provider is unavailable or returned an invalid response; "
        "the knowledge-base text is kept."
    ),
    (
        "Adaptation par IA ignorée : la réponse du modèle a été rejetée par les contrôles ; "
        "le texte de la base est conservé."
    ): (
        "AI adaptation skipped: the model response was rejected by the checks; "
        "the knowledge-base text is kept."
    ),
    (
        "Adaptation par IA ignorée : la couche IA a signalé une erreur ; "
        "le texte de la base est conservé."
    ): "AI adaptation skipped: the AI layer reported an error; the knowledge-base text is kept.",
}


def replaced(document: Any, values: dict[str, str]) -> Any:
    """The document with each string value found in ``values`` replaced (the keys never are)."""
    if isinstance(document, dict):
        return {key: replaced(value, values) for key, value in document.items()}
    if isinstance(document, list):
        return [replaced(item, values) for item in document]
    return values.get(document, document) if isinstance(document, str) else document


def with_fallbacks(document: Any, values: dict[str, str]) -> Any:
    """The document with its fallback warnings translated; ``ai.warnings`` is sorted again."""
    result = replaced(document, values)
    result["ai"]["warnings"].sort()
    return result


def translated(document: Any) -> Any:
    """The document with the English texts of ``TRANSLATED_TEXTS``, the current order and every
    component that was not assessed, whatever the reason.
    """
    result = replaced(document, TRANSLATED_TEXTS)
    result["findings"].sort(key=lambda finding: finding["confidence"] == "possible")
    result["cve_correlation"]["unassessed_components"] = [
        {"name": component["name"], "version": component["version"]}
        for component in result["components"]
        if component["cve_check"] in {"unassessed", "not_applicable"}
    ]
    return result


def texts(document: Any) -> set[str]:
    """Every string value of a JSON document."""
    if isinstance(document, dict):
        document = list(document.values())
    if isinstance(document, list):
        return set().union(*(texts(item) for item in document))
    return {document} if isinstance(document, str) else set()
