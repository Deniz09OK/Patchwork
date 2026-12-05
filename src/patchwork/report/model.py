"""Modèle commun de rapport (schema_version 2).

Politique de version : toute modification de la structure (ajout, retrait, renommage, changement
de type ou de sémantique d'un champ) incrémente ``schema_version`` et publie un nouveau fichier
``schemas/report-vN.schema.json``. Les anciens schémas restent publiés et inchangés : un rapport de
version N reste valide contre ``report-vN.schema.json`` (le modèle v1 est gelé dans ``model_v1``).
Un lecteur choisit le schéma d'après ``schema_version`` et doit refuser une version inconnue (voir
``export.load_report``).

Nouveautés de la version 2 : ``scan.mode`` peut valoir ``active-safe`` ; blocs ``ownership``
(preuve de propriété), ``probes`` (sondes actives) et ``data_quality`` ; remédiations de type
``config``. Un rapport passif contient aussi ces blocs, dans l'état explicite ``not_requested`` :
l'absence d'une sonde n'est jamais présentée comme « non exposé ».

Conventions : horodatages en UTC au format ``AAAA-MM-JJThh:mm:ssZ`` ; dates au format
``AAAA-MM-JJ`` ; ``null`` signifie « information inconnue, indisponible ou sans objet », jamais
``false`` ni ``0`` par défaut. La sévérité éditoriale des sondes (``editorial_severity``) est un
classement de la base de remédiation, jamais un score CVSS : elle n'a aucune priorité numérique.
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
from patchwork.safety.catalog import MAX_PROBE_REQUESTS, PROBE_PATHS, ProbeId

__all__ = [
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
]

ProbeName = Literal["git-head", "server-status", "directory-listing"]
ProbePath = Literal["/.git/HEAD", "/server-status", "/"]
OutcomeName = Literal["exposed", "not_exposed", "inconclusive", "error"]
SignatureName = Literal[
    "git-head-ref",
    "git-head-detached",
    "apache-server-status",
    "directory-listing-nginx",
    "directory-listing-apache",
    "directory-listing-python",
    "directory-listing-iis",
]
ReasonName = Literal[
    "signature_observed",
    "access_refused",
    "not_found",
    "signature_absent",
    "not_html",
    "redirect_not_followed",
    "unexpected_status",
    "server_error",
    "truncated",
    "binary_content",
    "undecodable",
    "unsupported_charset",
    "unexpected_layout",
    "probe_failed",
    "budget_exhausted",
    "probes_halted",
    "not_run",
]
Origin = Annotated[str, Field(pattern=r"^https?://[^/?#\s@]+$")]
Fingerprint = Annotated[str, Field(pattern=r"^[0-9a-f]{12}$")]

# Raisons permises pour chaque résultat : aucune combinaison ambiguë.
REASONS_BY_OUTCOME: dict[str, frozenset[str]] = {
    "exposed": frozenset({"signature_observed"}),
    "not_exposed": frozenset({"access_refused", "not_found", "signature_absent", "not_html"}),
    "inconclusive": frozenset(
        {
            "redirect_not_followed",
            "unexpected_status",
            "truncated",
            "binary_content",
            "undecodable",
            "unsupported_charset",
            "unexpected_layout",
        }
    ),
    "error": frozenset(
        {"server_error", "probe_failed", "budget_exhausted", "probes_halted", "not_run"}
    ),
}
# Sans réponse HTTP : le statut est alors null.
NO_RESPONSE_REASONS = frozenset({"probe_failed", "budget_exhausted", "probes_halted", "not_run"})
SIGNATURES_BY_PROBE: dict[str, frozenset[str]] = {
    "git-head": frozenset({"git-head-ref", "git-head-detached"}),
    "server-status": frozenset({"apache-server-status"}),
    "directory-listing": frozenset(
        {
            "directory-listing-nginx",
            "directory-listing-apache",
            "directory-listing-python",
            "directory-listing-iis",
        }
    ),
}
PROBE_ORDER: tuple[str, ...] = tuple(probe.value for probe in ProbeId)


class ScanInfo(_Model):
    # URL de la cible sans paramètres de requête, fragment ni identifiants.
    target: str
    # passive : requêtes GET/HEAD ordinaires ; active-safe : ajoute les trois sondes du catalogue,
    # après preuve de propriété.
    mode: Literal["passive", "active-safe"]
    allow_private: bool
    limits: LimitsInfo
    pages_explored: int
    pages_not_explored: list[CrawlErrorInfo]
    crawl_interrupted: bool


class RemediationInfo(_Model):
    """Remédiation issue de la base validée.

    ``match`` : ``cve``, ``component``, ``config`` (exposition observée par une sonde) ou ``none``.
    ``relation`` : ``direct`` (entrée de la CVE, règle qui cite cette CVE, ou entrée de la sonde),
    ``indirect`` (règle de composant qui ne cite pas cette CVE : à vérifier), ``component``
    (remédiation d'un composant, sans CVE) ou ``none`` (pas encore de remédiation validée).
    """

    status: Literal["available", "none"]
    match: Literal["cve", "component", "config", "none"]
    relation: Literal["direct", "indirect", "component", "none"]
    source: Literal["kb"]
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


class OwnershipInfo(_Model):
    """Preuve de propriété de la cible, exigée avant toute sonde active.

    ``not_requested`` : mode passif, aucune preuve demandée. ``verified`` : jeton publié (fichier
    ``well-known`` ou balise ``meta``). ``loopback_exempt`` : cible de loopback, preuve levée sans
    défi. Ni le jeton, ni son hachage, ni le contenu publié ne figurent dans le rapport ;
    ``challenge_fingerprint`` (12 caractères) identifie seulement le défi.
    """

    status: Literal["not_requested", "verified", "loopback_exempt"]
    method: Literal["well-known", "meta", "loopback"] | None
    origin: Origin | None
    verified_at: Timestamp | None
    expires_at: Timestamp | None
    challenge_fingerprint: Fingerprint | None

    @model_validator(mode="after")
    def _coherent(self) -> Self:
        values = (self.method, self.origin, self.verified_at, self.expires_at)
        if self.status == "not_requested":
            if any(item is not None for item in (*values, self.challenge_fingerprint)):
                raise ValueError("ownership not_requested : tous les champs doivent être null")
            return self
        if any(item is None for item in values):
            raise ValueError("ownership : méthode, origine et dates sont requises")
        if self.status == "verified" and (
            self.method not in {"well-known", "meta"} or self.challenge_fingerprint is None
        ):
            raise ValueError(
                "ownership verified : méthode well-known ou meta et empreinte requises"
            )
        if self.status == "loopback_exempt" and (
            self.method != "loopback" or self.challenge_fingerprint is not None
        ):
            raise ValueError("ownership loopback_exempt : méthode loopback, sans empreinte")
        if self.verified_at and self.expires_at and self.expires_at < self.verified_at:
            raise ValueError("ownership : expiration antérieure à la vérification")
        return self


class EditorialSeverity(_Model):
    """Classement éditorial repris de l'entrée de la base : ce n'est pas un score CVSS."""

    level: Literal["info", "low", "medium", "high", "critical"]
    basis: Literal["knowledge-base"]
    entry_id: str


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


class ProbeQuality(_Model):
    """Qualité des sondes ; tout est null (ou vide) si elles n'ont pas été demandées."""

    requested: bool
    # Vrai si les trois sondes ont une conclusion (exposed ou not_exposed).
    complete: bool | None
    # Vrai si le budget global de requêtes a été épuisé.
    budget_exhausted: bool | None
    # Vrai si une limitation de débit, des erreurs répétées ou la durée ont arrêté les sondes.
    halted: bool | None
    not_run: list[ProbeName]
    errors: list[ProbeName]
    inconclusive: list[ProbeName]


class DataQuality(_Model):
    """Ce qui manque ou est partiel dans ce rapport, par source de données."""

    crawl_complete: bool
    # null si la corrélation CVE n'a pas été demandée.
    cve_complete: bool | None
    probes: ProbeQuality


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


class Report(_Model):
    schema_version: Literal[2]
    generated_at: Timestamp
    tool: ToolInfo
    scan: ScanInfo
    ownership: OwnershipInfo
    components: list[ComponentInfo]
    cve_correlation: CveCorrelation
    findings: list[FindingInfo]
    probes: ProbesInfo
    data_quality: DataQuality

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
        return self
