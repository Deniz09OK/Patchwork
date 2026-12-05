"""Vue commune du rapport, en français, partagée par les rendus Markdown et HTML.

Toutes les informations (avertissements, libellés, états des sources) sont calculées ici, une seule
fois, à partir du modèle de rapport : les deux formats ne peuvent donc pas diverger. Les chaînes
issues de la cible, des CVE ou de la base restent brutes : l'échappement est fait au rendu.
"""

from dataclasses import dataclass

from patchwork.report.links import nvd_url, safe_https_url
from patchwork.report.model import (
    ComponentInfo,
    FindingInfo,
    RemediationInfo,
    Report,
    SourceStatus,
)

CONFIDENCE_LABELS = {
    "confirmed": "confirmée",
    "probable": "probable",
    "possible": "possible (à vérifier manuellement)",
}
RATING_LABELS = {
    "none": "aucune",
    "low": "faible",
    "medium": "moyenne",
    "high": "élevée",
    "critical": "critique",
}
RELATION_LABELS = {
    "direct": "Remédiation propre à cette CVE",
    "indirect": "Remédiation indirecte : règle de composant qui ne cite pas cette CVE, à vérifier",
    "component": "Remédiation de composant (sans CVE)",
    "none": "Pas encore de remédiation validée",
}
SOURCE_NAMES = {"nvd": "NVD", "kev": "CISA KEV", "epss": "FIRST EPSS"}
CVE_CHECK_LABELS = {
    "assessed": "CVE évaluées",
    "unassessed": "CVE non évaluées (NVD indisponible)",
    "not_applicable": "pas de corrélation CVE possible (version ou technologie sans table CPE)",
    "not_requested": "corrélation CVE non demandée",
}
GENERAL_LIMITS = (
    "Une correspondance par version est « probable » : elle ne prouve pas l'exploitabilité.",
    "Une version corrigée indiquée ne prouve pas que le correctif est installé : les distributions "
    "peuvent rétroporter des correctifs sans changer le numéro de version, et Patchwork ne "
    "vérifie pas les correctifs installés.",
    "Une remédiation de composant corrige les avis qu'elle cite ; elle ne garantit pas l'absence "
    "d'autres vulnérabilités.",
    "La priorité combine KEV, EPSS et le score CVSS ; elle n'est pas un score de risque.",
    "Les remédiations proviennent de la base validée du projet, relue par des humains ; "
    "aucune n'est déduite ni générée.",
)


@dataclass(frozen=True, slots=True)
class LinkView:
    label: str
    url: str | None  # None : à afficher comme du texte, jamais comme un lien


@dataclass(frozen=True, slots=True)
class SnippetView:
    platform: str | None
    code: str


@dataclass(frozen=True, slots=True)
class RemediationView:
    available: bool
    relation: str
    relation_label: str
    manual_verification: bool
    title: str | None
    summary: str
    steps: tuple[str, ...]
    snippets: tuple[SnippetView, ...]
    fixed_in: tuple[str, ...]
    references: tuple[LinkView, ...]
    reviewed_on: str | None
    caveats: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class EvidenceView:
    url: str
    source: str
    detail: str


@dataclass(frozen=True, slots=True)
class ComponentView:
    heading: str
    confidence_label: str
    cve_check_label: str
    evidence: tuple[EvidenceView, ...]
    remediation: RemediationView


@dataclass(frozen=True, slots=True)
class FindingView:
    id: str
    nvd: LinkView | None
    component: str
    confidence_label: str
    manual_verification: bool
    cvss_label: str
    priority_label: str
    priority_incomplete: bool
    kev_label: str
    epss_label: str
    description: str
    remediation: RemediationView


@dataclass(frozen=True, slots=True)
class SourceView:
    name: str
    label: str
    state: str  # fresh | stale | unavailable | not_queried


@dataclass(frozen=True, slots=True)
class PageIssueView:
    url: str
    message: str
    fatal: bool


@dataclass(frozen=True, slots=True)
class ReportView:
    generated_at: str
    tool: str
    schema_version: int
    target: str
    mode: str
    pages_explored: int
    limits: tuple[str, ...]
    warnings: tuple[str, ...]
    correlation_requested: bool
    sources: tuple[SourceView, ...]
    unassessed: tuple[str, ...]
    page_issues: tuple[PageIssueView, ...]
    crawl_interrupted: bool
    components: tuple[ComponentView, ...]
    findings: tuple[FindingView, ...]
    general_limits: tuple[str, ...]


def build_view(report: Report) -> ReportView:
    findings = tuple(_finding(finding, report) for finding in report.findings)
    return ReportView(
        generated_at=report.generated_at,
        tool=f"{report.tool.name} {report.tool.version}",
        schema_version=report.schema_version,
        target=report.scan.target,
        mode="passif (requêtes GET et HEAD ordinaires)",
        pages_explored=report.scan.pages_explored,
        limits=_limits(report),
        warnings=_warnings(report),
        correlation_requested=report.cve_correlation.requested,
        sources=_sources(report),
        unassessed=tuple(
            _label(ref.name, ref.version) for ref in report.cve_correlation.unassessed_components
        ),
        page_issues=tuple(
            PageIssueView(item.url, item.message, item.fatal)
            for item in report.scan.pages_not_explored
        ),
        crawl_interrupted=report.scan.crawl_interrupted,
        components=tuple(_component(component) for component in report.components),
        findings=findings,
        general_limits=GENERAL_LIMITS,
    )


def _label(name: str, version: str | None) -> str:
    return f"{name} {version}" if version else f"{name} (version inconnue)"


def _limits(report: Report) -> tuple[str, ...]:
    limits = report.scan.limits
    return (
        f"{limits.requests_per_second:g} requête(s) par seconde, "
        f"{limits.max_concurrent_requests} connexion(s) simultanée(s)",
        f"{limits.max_pages} page(s) au plus, profondeur {limits.max_depth}",
        f"délai par requête {limits.request_timeout_seconds:g} s, "
        f"durée du scan {limits.scan_duration_seconds} s, "
        f"réponse limitée à {limits.max_response_bytes} octets",
        "adresses privées autorisées (laboratoire local)"
        if report.scan.allow_private
        else "adresses non publiques refusées",
    )


def _source_view(name: str, status: SourceStatus) -> SourceView:
    display = SOURCE_NAMES[name]
    if status.status == "stale":
        label = f"{display} : données PÉRIMÉES, récupérées le {status.stale_since}"
    elif status.status == "unavailable":
        label = f"{display} : INDISPONIBLE"
    elif status.status == "not_queried":
        label = f"{display} : non interrogée"
    else:
        label = f"{display} : données fraîches"
    return SourceView(display, label, status.status)


def _sources(report: Report) -> tuple[SourceView, ...]:
    sources = report.cve_correlation.sources
    return (
        _source_view("nvd", sources.nvd),
        _source_view("kev", sources.kev),
        _source_view("epss", sources.epss),
    )


def _warnings(report: Report) -> tuple[str, ...]:
    warnings: list[str] = []
    correlation = report.cve_correlation
    if not correlation.requested:
        warnings.append(
            "La corrélation CVE n'a pas été demandée : ce rapport n'évalue aucune vulnérabilité "
            "connue et l'absence de résultat ne signifie pas l'absence de vulnérabilité."
        )
    for name, status in (
        ("nvd", correlation.sources.nvd),
        ("kev", correlation.sources.kev),
        ("epss", correlation.sources.epss),
    ):
        display = SOURCE_NAMES[name]
        if status.status == "stale":
            warnings.append(
                f"Données {display} périmées (récupérées le {status.stale_since}) : elles ont été "
                "utilisées faute de source disponible et ne sont pas à jour."
            )
        elif status.status == "unavailable":
            consequence = {
                "nvd": "aucune CVE n'a pu être évaluée.",
                "kev": "l'exploitation active n'a pas pu être vérifiée.",
                "epss": "les probabilités d'exploitation sont inconnues.",
            }[name]
            warnings.append(f"{display} indisponible : {consequence}")
    if correlation.unassessed_components:
        names = ", ".join(
            _label(ref.name, ref.version) for ref in correlation.unassessed_components
        )
        warnings.append(
            f"Composants non évalués faute de données NVD : {names}. L'absence de CVE affichée ne "
            "les concerne pas."
        )
    incomplete = sum(1 for finding in report.findings if not finding.priority.complete)
    if incomplete:
        warnings.append(
            f"{incomplete} résultat(s) avec une priorité incomplète : KEV ou EPSS manquait, la "
            "valeur est un minorant."
        )
    manual = sum(
        1 for finding in report.findings if finding.remediation.manual_verification_required
    )
    if manual:
        warnings.append(
            f"{manual} résultat(s) à vérifier manuellement : confiance « possible » ou remédiation "
            "indirecte."
        )
    missing = sum(1 for finding in report.findings if finding.remediation.status == "none")
    if missing:
        warnings.append(
            f"{missing} résultat(s) sans remédiation validée dans la base : aucune n'est déduite."
        )
    if report.scan.crawl_interrupted:
        warnings.append(
            "L'exploration s'est arrêtée avant la fin (erreur du scan) : "
            "les résultats sont partiels."
        )
    if report.scan.pages_not_explored:
        warnings.append(
            f"{len(report.scan.pages_not_explored)} page(s) non explorée(s) : "
            "voir la section dédiée."
        )
    return tuple(warnings)


def _remediation(info: RemediationInfo) -> RemediationView:
    return RemediationView(
        available=info.status == "available",
        relation=info.relation,
        relation_label=RELATION_LABELS[info.relation],
        manual_verification=info.manual_verification_required,
        title=info.title,
        summary=info.summary,
        steps=tuple(info.steps),
        snippets=tuple(SnippetView(snippet.platform, snippet.code) for snippet in info.snippets),
        fixed_in=tuple(info.fixed_in),
        references=tuple(LinkView(url, safe_https_url(url)) for url in info.references),
        reviewed_on=info.reviewed_on,
        caveats=tuple(info.caveats),
    )


def _component(component: ComponentInfo) -> ComponentView:
    return ComponentView(
        heading=_label(component.name, component.version),
        confidence_label=CONFIDENCE_LABELS[component.confidence.value],
        cve_check_label=CVE_CHECK_LABELS[component.cve_check],
        evidence=tuple(EvidenceView(e.url, e.source, e.detail) for e in component.evidence),
        remediation=_remediation(component.remediation),
    )


def _finding(finding: FindingInfo, report: Report) -> FindingView:
    sources = report.cve_correlation.sources
    cvss = (
        f"{finding.cvss.base_score:.1f} (niveau CVSS : {RATING_LABELS[finding.cvss.rating]})"
        if finding.cvss
        else "pas de score CVSS"
    )
    if finding.kev is None:
        kev = "inconnu (source CISA KEV indisponible)"
    else:
        kev = "oui, activement exploitée (catalogue CISA KEV)" if finding.kev else "non listée"
    if finding.epss is not None:
        epss = f"{finding.epss:.3f}"
    elif sources.epss.status == "unavailable":
        epss = "inconnu (source FIRST EPSS indisponible)"
    else:
        epss = "aucun score publié"
    priority = str(finding.priority.value)
    if not finding.priority.complete:
        missing = " et ".join(SOURCE_NAMES[name] for name in finding.priority.missing_inputs)
        priority += f" (incomplète : {missing} manquant)"
    link = nvd_url(finding.id)
    return FindingView(
        id=finding.id,
        nvd=LinkView(f"{finding.id} sur la NVD", link) if link else None,
        component=_label(finding.component.name, finding.component.version),
        confidence_label=CONFIDENCE_LABELS[finding.confidence.value],
        manual_verification=finding.remediation.manual_verification_required,
        cvss_label=cvss,
        priority_label=priority,
        priority_incomplete=not finding.priority.complete,
        kev_label=kev,
        epss_label=epss,
        description=finding.description,
        remediation=_remediation(finding.remediation),
    )
