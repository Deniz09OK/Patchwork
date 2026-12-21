"""Modèle de rapport schema_version 3, gelé : tel que publié par la version 0.5.1 de l'outil.

Le modèle courant est ``model`` (version 4, identique à celle-ci sauf son numéro). Ce module ne
change plus jamais : un rapport de version 3 reste lu et validé par ce modèle et par
``schemas/report-v3.schema.json`` (dont l'empreinte est vérifiée par un test).

Politique de version : toute modification de la structure (ajout, retrait, renommage, changement
de type ou de sémantique d'un champ) incrémente ``schema_version`` et publie un nouveau fichier
``schemas/report-vN.schema.json``. Les anciens schémas restent publiés et inchangés : un rapport de
version N reste valide contre ``report-vN.schema.json`` (les modèles v1 et v2 sont gelés dans
``model_v1`` et ``model_v2``). Un lecteur choisit le schéma d'après ``schema_version`` et doit
refuser une version inconnue (voir ``export.load_report``).

Nouveautés de la version 3 (par rapport à la version 2) :

- bloc ``ai`` : ``not_requested`` quand l'IA n'est pas utilisée (tous les rapports sans IA), sinon
  ``completed`` ou ``partial`` avec le fournisseur, le modèle, les compteurs et les avertissements ;
- chaque remédiation porte un bloc ``adaptation`` (``not_requested``, ``not_eligible``, ``adapted``
  ou ``fallback``) et son ``source`` vaut ``kb`` ou ``kb+ai``.

Le texte de la base (``summary``, ``steps``, ``snippets``...) n'est **jamais modifié** par
l'adaptation : le texte généré vit uniquement dans ``adaptation.text``, signalé comme à vérifier.
Un texte rejeté, une erreur du fournisseur ou un message du serveur n'apparaissent jamais dans le
rapport : seuls un code de repli fermé et un avertissement à texte fixe sont publiés.

Les blocs, énumérations et validations de la version 2 sont repris de ``model_v2`` quand ils sont
inchangés ; les classes qui contiennent une remédiation sont redéfinies ici.
"""

from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from patchwork.models import Confidence
from patchwork.report.model_v1 import (
    ComponentRef,
    CrawlErrorInfo,
    CveCorrelation,
    CvssInfo,
    DataSources,
    EvidenceInfo,
    IsoDate,
    LimitsInfo,
    PriorityInfo,
    SnippetInfo,
    SourceStatus,
    Timestamp,
    ToolInfo,
    _Model,
)
from patchwork.report.model_v2 import (
    NO_RESPONSE_REASONS,
    PROBE_ORDER,
    REASONS_BY_OUTCOME,
    SIGNATURES_BY_PROBE,
    DataQuality,
    EditorialSeverity,
    OutcomeName,
    OwnershipInfo,
    ProbeName,
    ProbePath,
    ProbeQuality,
    ReasonName,
    ScanInfo,
    SignatureName,
)
from patchwork.safety.catalog import MAX_PROBE_REQUESTS, PROBE_PATHS, ProbeId

__all__ = [
    "AdaptationInfo",
    "AdaptedTextInfo",
    "AiInfo",
    "ComponentInfo",
    "ComponentRef",
    "CrawlErrorInfo",
    "CveCorrelation",
    "CvssInfo",
    "DataQuality",
    "DataSources",
    "EditorialSeverity",
    "EvidenceInfo",
    "FindingInfo",
    "LimitsInfo",
    "OwnershipInfo",
    "PriorityInfo",
    "ProbeInfo",
    "ProbePath",
    "ProbeQuality",
    "ProbesInfo",
    "RemediationInfo",
    "Report",
    "ScanInfo",
    "SnippetInfo",
    "SourceStatus",
    "ToolInfo",
    "ai_info",
    "probe_quality",
    "remediations_of",
]

FallbackReason = Literal["disabled", "unsafe_input", "unavailable", "rejected", "error"]
AdaptationStatus = Literal["not_requested", "not_eligible", "adapted", "fallback"]
Provider = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,39}$")]
ModelName = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$")]

# Avertissements de repli : textes fixes, identiques à ceux du service d'adaptation (un test le
# vérifie). Le rapport n'accepte aucun autre texte : rien de ce que renvoie un serveur ou un modèle
# ne peut y entrer.
_FALLBACK_CAUSES: dict[str, str] = {
    "disabled": "l'IA est désactivée",
    "unsafe_input": "une donnée de l'entrée ne peut pas être envoyée au modèle",
    "unavailable": "le fournisseur d'IA est indisponible ou a répondu de façon invalide",
    "rejected": "la réponse du modèle a été rejetée par les contrôles",
    "error": "la couche IA a signalé une erreur",
}
FALLBACK_WARNINGS: dict[str, str] = {
    reason: f"Adaptation par IA ignorée : {cause} ; le texte de la base est conservé."
    for reason, cause in _FALLBACK_CAUSES.items()
}

# Mêmes bornes que le validateur de sortie du modèle (docs/ai.md, section 8).
MAX_ADAPTED_SUMMARY = 600
MAX_ADAPTED_STEP = 400
MAX_ADAPTED_NOTE = 300
MAX_ADAPTED_STEPS = 8
MAX_ADAPTED_NOTES = 3


class AdaptedTextInfo(_Model):
    """Texte généré par l'IA et validé, **à vérifier avant application**.

    Prose seulement : jamais de code, d'extrait, de lien ni de version absente de l'entrée de la
    base. Il ne remplace ni ne complète le texte de la base, qui reste dans la remédiation.
    """

    summary: Annotated[str, Field(min_length=1, max_length=MAX_ADAPTED_SUMMARY)]
    steps: Annotated[
        list[Annotated[str, Field(min_length=1, max_length=MAX_ADAPTED_STEP)]],
        Field(min_length=1, max_length=MAX_ADAPTED_STEPS),
    ]
    notes: Annotated[
        list[Annotated[str, Field(min_length=1, max_length=MAX_ADAPTED_NOTE)]],
        Field(max_length=MAX_ADAPTED_NOTES),
    ]


class AdaptationInfo(_Model):
    """Résultat de l'adaptation par IA d'une remédiation.

    - ``not_requested`` : l'IA n'est pas utilisée dans ce rapport ;
    - ``not_eligible`` : l'IA est utilisée, mais cette remédiation n'est pas une remédiation de CVE
      ou de composant disponible (aucune remédiation, ou exposition de configuration) ;
    - ``adapted`` : texte généré et validé dans ``text`` ; ``from_cache`` indique s'il vient du
      cache local ;
    - ``fallback`` : le texte de la base est conservé ; ``fallback_reason`` est un code fermé et
      ``warning`` un texte fixe. Aucun message du fournisseur ni texte rejeté n'est publié.
    """

    status: AdaptationStatus
    text: AdaptedTextInfo | None
    # null sauf pour un texte adapté.
    from_cache: bool | None
    fallback_reason: FallbackReason | None
    warning: str | None

    @model_validator(mode="after")
    def _coherent(self) -> Self:
        if self.status == "adapted":
            if self.text is None or self.from_cache is None:
                raise ValueError("adaptation adapted : texte et origine (cache) requis")
            if self.fallback_reason is not None or self.warning is not None:
                raise ValueError("adaptation adapted : ni raison de repli ni avertissement")
        elif self.status == "fallback":
            if self.fallback_reason is None or self.warning is None:
                raise ValueError("adaptation fallback : raison et avertissement requis")
            if self.text is not None or self.from_cache is not None:
                raise ValueError("adaptation fallback : aucun texte généré")
            if self.warning != FALLBACK_WARNINGS[self.fallback_reason]:
                raise ValueError("adaptation fallback : avertissement différent du texte fixe")
        elif any(
            item is not None
            for item in (self.text, self.from_cache, self.fallback_reason, self.warning)
        ):
            raise ValueError(f"adaptation {self.status} : tous les champs doivent être null")
        return self


NOT_REQUESTED = AdaptationInfo(
    status="not_requested", text=None, from_cache=None, fallback_reason=None, warning=None
)


class RemediationInfo(_Model):
    """Remédiation issue de la base validée, éventuellement accompagnée d'un texte adapté.

    ``match`` : ``cve``, ``component``, ``config`` (exposition observée par une sonde) ou ``none``.
    ``relation`` : ``direct`` (entrée de la CVE, règle qui cite cette CVE, ou entrée de la sonde),
    ``indirect`` (règle de composant qui ne cite pas cette CVE : à vérifier), ``component``
    (remédiation d'un composant, sans CVE) ou ``none`` (pas encore de remédiation validée).
    ``source`` : ``kb`` (texte de la base seul) ou ``kb+ai`` (la base, plus un texte adapté dans
    ``adaptation.text``). Les champs de texte, d'extraits, de versions et de références sont **ceux
    de la base, inchangés**, quel que soit l'état de l'adaptation.
    """

    status: Literal["available", "none"]
    match: Literal["cve", "component", "config", "none"]
    relation: Literal["direct", "indirect", "component", "none"]
    source: Literal["kb", "kb+ai"]
    entry_id: str | None
    title: str | None
    summary: str
    steps: list[str]
    snippets: list[SnippetInfo]
    fixed_in: list[str]
    references: list[str]
    reviewed_on: IsoDate | None
    confidence: Confidence
    manual_verification_required: bool
    caveats: list[str]
    adaptation: AdaptationInfo

    @property
    def eligible(self) -> bool:
        """Seules les remédiations de CVE et de composant disponibles peuvent être adaptées."""
        return self.status == "available" and self.match in {"cve", "component"}

    @model_validator(mode="after")
    def _coherent_adaptation(self) -> Self:
        status = self.adaptation.status
        if (self.source == "kb+ai") != (status == "adapted"):
            raise ValueError("remédiation : source « kb+ai » si et seulement si texte adapté")
        if status in {"adapted", "fallback"} and not self.eligible:
            raise ValueError("remédiation : seule une remédiation de CVE ou de composant s'adapte")
        if status == "not_eligible" and self.eligible:
            raise ValueError("remédiation : une remédiation éligible n'est jamais « not_eligible »")
        return self


class ComponentInfo(_Model):
    name: str
    version: str | None
    confidence: Confidence
    evidence: list[EvidenceInfo]
    # assessed : CVE évaluées ; unassessed : NVD indisponible ; not_applicable : version ou CPE
    # absents ; not_requested : corrélation CVE non demandée.
    cve_check: Literal["assessed", "unassessed", "not_applicable", "not_requested"]
    remediation: RemediationInfo


class FindingInfo(_Model):
    id: str
    kind: Literal["cve"]
    description: str
    component: ComponentRef
    confidence: Confidence
    cvss: CvssInfo | None
    priority: PriorityInfo
    # null : information inconnue ou source indisponible, jamais false ou 0 par défaut.
    kev: bool | None
    epss: float | None
    remediation: RemediationInfo


class ProbeInfo(_Model):
    """Résultat d'une sonde : aucun contenu de la réponse, seulement des codes fermés."""

    id: ProbeName
    path: ProbePath
    # null seulement si aucune réponse n'a été obtenue (sonde échouée, budget, arrêt, non lancée).
    status_code: Annotated[int, Field(ge=100, le=599)] | None
    outcome: OutcomeName
    # Confirmé seulement si la signature est directement observée ; null sans conclusion.
    confidence: Confidence | None
    signature: SignatureName | None
    reason: ReasonName
    truncated: bool
    # Non null seulement pour une exposition dont l'entrée de la base fournit un classement.
    editorial_severity: EditorialSeverity | None
    # Non null seulement pour une exposition : entrée validée ou absence explicite.
    remediation: RemediationInfo | None

    @model_validator(mode="after")
    def _coherent(self) -> Self:
        if PROBE_PATHS[ProbeId(self.id)] != self.path:
            raise ValueError("sonde : chemin différent de celui du catalogue")
        if self.reason not in REASONS_BY_OUTCOME[self.outcome]:
            raise ValueError("sonde : raison incompatible avec le résultat")
        if (self.status_code is None) != (self.reason in NO_RESPONSE_REASONS):
            raise ValueError("sonde : statut null si et seulement si aucune réponse")
        exposed = self.outcome == "exposed"
        if exposed != (self.signature is not None):
            raise ValueError("sonde : signature requise si et seulement si exposée")
        if self.signature is not None and self.signature not in SIGNATURES_BY_PROBE[self.id]:
            raise ValueError("sonde : signature étrangère à cette sonde")
        if exposed != (self.remediation is not None):
            raise ValueError(
                "sonde : remédiation (ou absence explicite) si et seulement si exposée"
            )
        if self.outcome in {"exposed", "not_exposed"}:
            if self.confidence is None:
                raise ValueError("sonde : confiance requise pour un résultat concluant")
            if (self.confidence is Confidence.CONFIRMED) != exposed:
                raise ValueError("sonde : « confirmed » réservé à la signature observée")
        elif self.confidence is not None:
            raise ValueError("sonde : pas de confiance sans conclusion")
        has_entry = self.remediation is not None and self.remediation.status == "available"
        if (self.editorial_severity is not None) != has_entry:
            raise ValueError("sonde : sévérité éditoriale si et seulement si entrée disponible")
        if self.editorial_severity is not None and self.remediation is not None:
            if self.editorial_severity.entry_id != self.remediation.entry_id:
                raise ValueError(
                    "sonde : la sévérité éditoriale doit citer l'entrée de remédiation"
                )
        return self


def _conclusive(probe: ProbeInfo) -> bool:
    return probe.outcome in {"exposed", "not_exposed"}


class ProbesInfo(_Model):
    """Sondes actives. ``not_requested`` : mode passif, aucune sonde, donc aucune conclusion.

    En mode actif, ``results`` contient exactement les trois sondes du catalogue, dans l'ordre du
    catalogue ; ``completed`` si toutes ont une conclusion (exposed ou not_exposed), sinon
    ``partial``.
    """

    status: Literal["not_requested", "completed", "partial"]
    # Budget global de requêtes pour les sondes ; null en mode passif.
    max_requests: int | None
    results: list[ProbeInfo]

    @model_validator(mode="after")
    def _coherent(self) -> Self:
        if self.status == "not_requested":
            if self.results or self.max_requests is not None:
                raise ValueError("probes not_requested : aucun résultat ni budget")
            return self
        if self.max_requests != MAX_PROBE_REQUESTS:
            raise ValueError("probes : budget différent du budget publié")
        if tuple(item.id for item in self.results) != PROBE_ORDER:
            raise ValueError("probes : les trois sondes du catalogue, dans l'ordre, sont requises")
        complete = all(_conclusive(item) for item in self.results)
        if (self.status == "completed") != complete:
            raise ValueError("probes : statut incohérent avec les résultats")
        return self


def probe_quality(probes: ProbesInfo) -> ProbeQuality:
    """Calcule la qualité des sondes à partir de leurs résultats (jamais saisie à la main)."""
    if probes.status == "not_requested":
        return ProbeQuality(
            requested=False,
            complete=None,
            budget_exhausted=None,
            halted=None,
            not_run=[],
            errors=[],
            inconclusive=[],
        )
    reasons = {item.reason for item in probes.results}
    return ProbeQuality(
        requested=True,
        complete=probes.status == "completed",
        budget_exhausted="budget_exhausted" in reasons,
        halted="probes_halted" in reasons,
        not_run=[
            item.id
            for item in probes.results
            if item.reason in {"budget_exhausted", "not_run", "probes_halted"}
        ],
        errors=[item.id for item in probes.results if item.outcome == "error"],
        inconclusive=[item.id for item in probes.results if item.outcome == "inconclusive"],
    )


class AiInfo(_Model):
    """Utilisation de l'IA dans ce rapport ; tout est null (ou vide) si elle n'est pas demandée.

    ``not_requested`` : aucune IA, toutes les remédiations sont celles de la base. Sinon
    ``completed`` (chaque remédiation éligible a un texte adapté) ou ``partial`` (au moins un repli
    sur le texte de la base). Les compteurs et les avertissements sont **calculés** à partir des
    remédiations du rapport, jamais saisis à la main. Un repli n'est ni une erreur du scan ni une
    donnée manquante : le texte de la base est complet et reste la source de vérité.
    """

    status: Literal["not_requested", "completed", "partial"]
    provider: Provider | None
    # null si le modèle n'est pas connu.
    model: ModelName | None
    # Remédiations de CVE ou de composant disponibles, comptées une fois par composant ou résultat.
    eligible: Annotated[int, Field(ge=0)] | None
    adapted: Annotated[int, Field(ge=0)] | None
    fallback: Annotated[int, Field(ge=0)] | None
    # Avertissements de repli distincts, triés ; textes fixes seulement.
    warnings: list[str]

    @model_validator(mode="after")
    def _coherent(self) -> Self:
        counts = (self.eligible, self.adapted, self.fallback)
        if self.status == "not_requested":
            if any(item is not None for item in (self.provider, self.model, *counts)):
                raise ValueError("ai not_requested : tous les champs doivent être null")
            if self.warnings:
                raise ValueError("ai not_requested : aucun avertissement")
            return self
        if self.provider is None or any(item is None for item in counts):
            raise ValueError("ai : fournisseur et compteurs requis")
        if self.eligible != (self.adapted or 0) + (self.fallback or 0):
            raise ValueError("ai : éligibles différents de adaptées plus replis")
        if (self.status == "partial") != bool(self.fallback):
            raise ValueError("ai : statut incohérent avec les replis")
        if self.warnings != sorted(set(self.warnings)):
            raise ValueError("ai : avertissements distincts et triés requis")
        if not set(self.warnings) <= set(FALLBACK_WARNINGS.values()):
            raise ValueError("ai : avertissement hors des textes fixes")
        return self


def remediations_of(
    components: list[ComponentInfo], findings: list[FindingInfo], probes: ProbesInfo
) -> list[RemediationInfo]:
    found = [item.remediation for item in components] + [item.remediation for item in findings]
    return found + [item.remediation for item in probes.results if item.remediation is not None]


def ai_info(
    remediations: list[RemediationInfo], *, provider: str | None, model: str | None
) -> AiInfo:
    """Calcule le bloc ``ai`` à partir des remédiations (jamais saisi à la main).

    ``provider`` vaut ``None`` quand l'IA n'est pas demandée.
    """
    if provider is None:
        return AiInfo(
            status="not_requested",
            provider=None,
            model=None,
            eligible=None,
            adapted=None,
            fallback=None,
            warnings=[],
        )
    adapted = sum(1 for item in remediations if item.adaptation.status == "adapted")
    fallback = sum(1 for item in remediations if item.adaptation.status == "fallback")
    return AiInfo(
        status="partial" if fallback else "completed",
        provider=provider,
        model=model,
        eligible=adapted + fallback,
        adapted=adapted,
        fallback=fallback,
        warnings=sorted(
            {item.adaptation.warning for item in remediations if item.adaptation.warning}
        ),
    )


class Report(_Model):
    schema_version: Literal[3]
    generated_at: Timestamp
    tool: ToolInfo
    scan: ScanInfo
    ownership: OwnershipInfo
    components: list[ComponentInfo]
    cve_correlation: CveCorrelation
    findings: list[FindingInfo]
    probes: ProbesInfo
    data_quality: DataQuality
    ai: AiInfo

    @model_validator(mode="after")
    def _coherent(self) -> Self:
        passive = self.scan.mode == "passive"
        if passive != (self.ownership.status == "not_requested"):
            raise ValueError("rapport : le mode actif exige une preuve de propriété, le passif non")
        if passive != (self.probes.status == "not_requested"):
            raise ValueError("rapport : le mode actif exige les sondes, le passif non")
        expected = DataQuality(
            crawl_complete=not self.scan.crawl_interrupted,
            cve_complete=self.cve_correlation.complete,
            probes=probe_quality(self.probes),
        )
        if self.data_quality != expected:
            raise ValueError("rapport : data_quality incohérent avec le contenu du rapport")
        remediations = remediations_of(self.components, self.findings, self.probes)
        requested = self.ai.status != "not_requested"
        # Chaque remédiation est cohérente seule (éligible si et seulement si adaptée ou en repli) :
        # ici, seul l'accord avec le bloc ai reste à vérifier.
        if any((item.adaptation.status != "not_requested") != requested for item in remediations):
            raise ValueError("rapport : état d'adaptation incohérent avec le bloc ai")
        if self.ai != ai_info(remediations, provider=self.ai.provider, model=self.ai.model):
            raise ValueError("rapport : ai incohérent avec les remédiations du rapport")
        return self
