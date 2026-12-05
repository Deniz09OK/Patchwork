"""Modèle de rapport schema_version 1 : GELÉ, il ne sert plus qu'à valider les anciens rapports.

Le schéma publié ``report-v1.schema.json`` en est issu et ne doit plus changer ; les nouveaux
rapports sont au format ``schema_version`` 2 (``model.py``). Description d'origine :

Politique de version : toute modification de la structure (ajout, retrait, renommage, changement
de type ou de sémantique d'un champ) incrémente ``schema_version`` et publie un nouveau fichier
``schemas/report-vN.schema.json``. Les anciens schémas restent publiés : un rapport de version N
reste valide contre ``report-vN.schema.json``. Un lecteur doit refuser une version inconnue.

Conventions : horodatages en UTC au format ``AAAA-MM-JJThh:mm:ssZ`` ; dates au format
``AAAA-MM-JJ`` ; ``null`` signifie « information inconnue ou indisponible », jamais ``false`` ni
``0`` par défaut.
"""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from patchwork.models import Confidence

Timestamp = Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")]
IsoDate = Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}$")]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ToolInfo(_Model):
    name: str
    version: str


class LimitsInfo(_Model):
    requests_per_second: float
    max_concurrent_requests: int
    max_pages: int
    max_depth: int
    request_timeout_seconds: float
    scan_duration_seconds: int
    max_response_bytes: int


class CrawlErrorInfo(_Model):
    # URL sans paramètres de requête ni identifiants.
    url: str
    message: str
    # Vrai si l'erreur a interrompu l'exploration entière (cible injoignable, durée dépassée...).
    fatal: bool


class ScanInfo(_Model):
    # URL de la cible sans paramètres de requête, fragment ni identifiants.
    target: str
    mode: Literal["passive"]
    allow_private: bool
    limits: LimitsInfo
    pages_explored: int
    pages_not_explored: list[CrawlErrorInfo]
    crawl_interrupted: bool


class EvidenceInfo(_Model):
    url: str
    source: str
    detail: str


class SnippetInfo(_Model):
    platform: str
    code: str


class RemediationInfo(_Model):
    """Remédiation issue de la base validée.

    ``relation`` : ``direct`` (entrée de la CVE, ou règle qui cite cette CVE), ``indirect`` (règle
    de composant qui ne cite pas cette CVE : à vérifier, elle ne vaut pas remédiation propre à la
    CVE), ``component`` (remédiation d'un composant, sans CVE) ou ``none`` (pas encore de
    remédiation validée).
    """

    status: Literal["available", "none"]
    match: Literal["cve", "component", "none"]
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


class ComponentRef(_Model):
    name: str
    version: str | None


class ComponentInfo(_Model):
    name: str
    version: str | None
    confidence: Confidence
    evidence: list[EvidenceInfo]
    # assessed : CVE évaluées ; unassessed : NVD indisponible ; not_applicable : version ou CPE
    # absents ; not_requested : corrélation CVE non demandée.
    cve_check: Literal["assessed", "unassessed", "not_applicable", "not_requested"]
    remediation: RemediationInfo


class CvssInfo(_Model):
    """Score CVSS de base et son niveau qualitatif (jamais une sévérité éditoriale)."""

    base_score: float
    rating: Literal["none", "low", "medium", "high", "critical"]


class PriorityInfo(_Model):
    value: int
    # Faux si KEV ou EPSS était indisponible : la valeur est alors un minorant.
    complete: bool
    missing_inputs: list[Literal["epss", "kev"]]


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


class SourceStatus(_Model):
    # fresh : donnée fraîche ; stale : cache périmé utilisé (stale_since renseigné) ;
    # unavailable : source indisponible ; not_queried : source non interrogée.
    status: Literal["fresh", "stale", "unavailable", "not_queried"]
    stale_since: Timestamp | None


class DataSources(_Model):
    nvd: SourceStatus
    kev: SourceStatus
    epss: SourceStatus


class CveCorrelation(_Model):
    requested: bool
    # null si la corrélation n'a pas été demandée.
    complete: bool | None
    unassessed_components: list[ComponentRef]
    sources: DataSources


class Report(_Model):
    schema_version: Literal[1]
    generated_at: Timestamp
    tool: ToolInfo
    scan: ScanInfo
    components: list[ComponentInfo]
    cve_correlation: CveCorrelation
    findings: list[FindingInfo]
