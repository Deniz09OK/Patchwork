"""Vue commune du rapport, en français, partagée par les rendus Markdown et HTML.

Toutes les informations (avertissements, libellés, états des sources) sont calculées ici, une seule
fois, à partir du modèle de rapport : les deux formats ne peuvent donc pas diverger. Les chaînes
issues de la cible, des CVE ou de la base restent brutes : l'échappement est fait au rendu.
"""

import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass

from patchwork.report.links import nvd_url, safe_https_url
from patchwork.report.model import (
    AdaptationInfo,
    AiInfo,
    ComponentInfo,
    FindingInfo,
    OwnershipInfo,
    ProbeInfo,
    ProbesInfo,
    RemediationInfo,
    Report,
    SourceStatus,
    remediations_of,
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
PROBE_RELATION_LABELS = {
    **RELATION_LABELS,
    "direct": "Remédiation propre à cette exposition (entrée de la base)",
}
MODE_LABELS = {
    "passive": "passif (requêtes GET et HEAD ordinaires)",
    "active-safe": (
        "active-safe (exploration passive, puis trois sondes actives après preuve de propriété)"
    ),
}
PROBE_TITLES = {
    "git-head": "Dépôt Git : /.git/HEAD",
    "server-status": "Page d'état Apache : /server-status",
    "directory-listing": "Listing de répertoire : /",
}
# Libellés distincts : une sonde non exécutée n'a jamais celui de « non exposé ».
OUTCOME_LABELS = {
    "exposed": "EXPOSÉ",
    "not_exposed": "non exposé",
    "inconclusive": "non concluant",
}
ERROR_LABELS = {
    "server_error": "ERREUR DU SERVEUR (aucune conclusion)",
    "probe_failed": "SONDE INTERROMPUE (aucune conclusion)",
    "probes_halted": "SONDE NON LANCÉE (sondes arrêtées)",
    "budget_exhausted": "SONDE NON LANCÉE (budget de requêtes épuisé)",
    "not_run": "SONDE NON LANCÉE",
}
REASON_LABELS = {
    "signature_observed": "signature observée directement",
    "access_refused": "accès refusé par le serveur (401 ou 403)",
    "not_found": "ressource absente (404 ou 410)",
    "signature_absent": "réponse complète sans la signature attendue",
    "not_html": "contenu qui n'est pas une page HTML",
    "redirect_not_followed": "redirection non suivie : la réponse finale n'a pas été observée",
    "unexpected_status": "statut HTTP inattendu",
    "server_error": "erreur du serveur (5xx)",
    "truncated": "réponse tronquée avant la fin de la signature",
    "binary_content": "contenu binaire",
    "undecodable": "contenu illisible dans son jeu de caractères",
    "unsupported_charset": "jeu de caractères non pris en charge",
    "unexpected_layout": "structure inattendue",
    "probe_failed": "la sonde n'a pas pu être envoyée ou terminée",
    "budget_exhausted": "budget de requêtes épuisé avant cette sonde",
    "probes_halted": "sondes arrêtées avant cette sonde (limitation de débit, erreurs ou durée)",
    "not_run": "aucun résultat enregistré pour cette sonde",
}
SIGNATURE_LABELS = {
    "git-head-ref": "fichier HEAD de Git (référence de branche)",
    "git-head-detached": "fichier HEAD de Git (commit direct)",
    "apache-server-status": "page d'état d'Apache (mod_status)",
    "directory-listing-nginx": "listing de répertoire nginx",
    "directory-listing-apache": "listing de répertoire Apache",
    "directory-listing-python": "listing de répertoire Python (http.server)",
    "directory-listing-iis": "listing de répertoire IIS",
}
SEVERITY_LABELS = {
    "info": "information",
    "low": "faible",
    "medium": "moyenne",
    "high": "élevée",
    "critical": "critique",
}
OWNERSHIP_STATUS_LABELS = {
    "not_requested": "non demandée (mode passif)",
    "verified": "vérifiée : le défi a été publié sur la cible",
    "loopback_exempt": "preuve levée : cible de loopback, aucune requête de vérification",
}
OWNERSHIP_METHOD_LABELS = {
    "well-known": "fichier /.well-known/patchwork-verify.txt",
    "meta": "balise meta patchwork-verify dans l'en-tête de la page d'accueil",
    "loopback": "exemption loopback (aucun défi)",
}
FINGERPRINT_NOTE = (
    "identifiant court du défi ; ni le jeton ni son empreinte complète ne figurent dans le rapport"
)
ACTIVE_LIMITS = (
    "Les sondes actives sont un catalogue fermé de trois requêtes GET sans paramètre, envoyées "
    "seulement après une preuve de propriété ; elles n'exploitent aucune vulnérabilité.",
    "Une exposition observée ne prouve pas qu'elle a été exploitée ; une sonde sans conclusion "
    "ne prouve pas l'absence d'exposition.",
    "La sévérité éditoriale d'une exposition vient de la base de remédiation validée ; ce n'est "
    "pas un score CVSS et elle n'a pas de priorité numérique.",
)
# Adaptation par IA : libellés fixes. Le rendu n'affiche jamais le texte d'un serveur ni d'un
# modèle rejeté : seulement ces libellés, choisis d'après un code fermé du rapport.
AI_STATUS_LABELS = {
    "completed": "terminée : aucun repli",
    "partial": "partielle : au moins une remédiation est restée sur le texte de la base",
}
ADAPTED_HEADING = "Texte adapté par l'IA : généré, à vérifier avant application"
ADAPTED_NOTICE = (
    "Texte généré par IA : il ne remplace pas le texte de la base ci-dessus, qui reste la seule "
    "source de vérité. Vérifier avant toute application."
)
FALLBACK_HEADING = "Texte de la base conservé : adaptation par IA non appliquée"
FALLBACK_LABELS = {
    "disabled": "IA désactivée",
    "unsafe_input": "une donnée de l'entrée ne pouvait pas être envoyée au modèle",
    "unavailable": "fournisseur d'IA indisponible ou réponse invalide",
    "rejected": "réponse du modèle rejetée par les contrôles",
    "error": "erreur de la couche IA",
}
ORIGIN_LABELS = {
    True: "relu depuis le cache local",
    False: "généré lors de ce scan",
}
AI_SECTION_NOTICE = (
    "Le texte adapté par IA est affiché sous le texte de la base de chaque remédiation concernée, "
    "signalé comme généré et à vérifier avant application. La base de remédiation reste la seule "
    "source de vérité."
)
AI_LIMITS = (
    "Le texte adapté par IA n'est pas issu de la base validée : il est généré à partir d'une "
    "entrée de la base et contrôlé par des règles strictes, mais aucune règle ne détecte un "
    "contresens exprimé en prose. Il reste à vérifier avant application.",
)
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
class AdaptedTextView:
    summary: str
    steps: tuple[str, ...]
    notes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AdaptationView:
    """Texte adapté par IA (``text``) ou repli sur la base (``fallback_label``), jamais les deux."""

    heading: str
    text: AdaptedTextView | None
    origin_label: str | None
    fallback_label: str | None
    notice: str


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
    # None sans IA et pour une remédiation non adaptable : rien n'est alors affiché.
    adaptation: AdaptationView | None = None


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
class OwnershipView:
    requested: bool
    status_label: str
    method_label: str | None
    origin: str | None
    verified_at: str | None
    expires_at: str | None
    fingerprint: str | None
    fingerprint_note: str


@dataclass(frozen=True, slots=True)
class ProbeView:
    id: str
    title: str
    request: str
    response: str
    outcome: str  # exposed | not_exposed | inconclusive | error (classe de style)
    outcome_label: str
    confidence_label: str
    signature_label: str
    reason_label: str
    truncated_label: str
    severity_label: str
    remediation: RemediationView | None


@dataclass(frozen=True, slots=True)
class ProbesView:
    requested: bool
    status_label: str
    budget_label: str | None
    quality: tuple[str, ...]
    items: tuple[ProbeView, ...]


@dataclass(frozen=True, slots=True)
class AiView:
    status_label: str
    provider: str
    model: str | None
    counts: str
    warnings: tuple[str, ...]
    notice: str


@dataclass(frozen=True, slots=True)
class ReportView:
    generated_at: str
    tool: str
    schema_version: int
    target: str
    mode: str
    active: bool
    ownership: OwnershipView
    probes: ProbesView
    ai: AiView | None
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
        mode=MODE_LABELS[report.scan.mode],
        active=report.scan.mode == "active-safe",
        ownership=_ownership(report.ownership),
        probes=_probes(report.probes, report),
        ai=_ai(report),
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
        general_limits=_general_limits(report),
    )


def _general_limits(report: Report) -> tuple[str, ...]:
    limits = GENERAL_LIMITS + ACTIVE_LIMITS if report.scan.mode == "active-safe" else GENERAL_LIMITS
    return limits + AI_LIMITS if report.ai.status != "not_requested" else limits


def _ai(report: Report) -> AiView | None:
    """Résumé de l'adaptation par IA ; ``None`` sans IA (le rendu reste celui d'avant)."""
    info: AiInfo = report.ai
    if info.status == "not_requested":
        return None
    assert info.provider is not None  # garanti par le modèle
    not_eligible = sum(
        1
        for item in remediations_of(report.components, report.findings, report.probes)
        if item.adaptation.status == "not_eligible"
    )
    counts = (
        f"{info.eligible} remédiation(s) adaptable(s) : {info.adapted} adaptée(s) par l'IA, "
        f"{info.fallback} restée(s) sur le texte de la base ; "
        f"{not_eligible} non adaptable(s) (aucune remédiation validée ou exposition de "
        "configuration)"
    )
    return AiView(
        status_label=AI_STATUS_LABELS[info.status],
        provider=info.provider,
        model=info.model,
        counts=counts,
        warnings=tuple(info.warnings),
        notice=AI_SECTION_NOTICE,
    )


def _generated(value: str) -> str:
    """Texte généré mis sur une seule ligne, sans caractère de contrôle, de format ni bidi.

    Le contrat du texte adapté est une prose d'une ligne : tout le reste (retours à la ligne,
    marques de direction, caractères invisibles) est remplacé par une espace, dans les deux
    formats. L'échappement du Markdown et du HTML s'applique ensuite, comme pour tout texte externe.
    """
    cleaned = (
        " "
        if unicodedata.category(character)[0] == "C" or character in "\u2028\u2029"
        else character
        for character in value
    )
    return " ".join("".join(cleaned).split())


def _adaptation(info: AdaptationInfo) -> AdaptationView | None:
    if info.status == "adapted" and info.text is not None and info.from_cache is not None:
        text = info.text
        return AdaptationView(
            heading=ADAPTED_HEADING,
            text=AdaptedTextView(
                _generated(text.summary),
                tuple(_generated(item) for item in text.steps),
                tuple(_generated(item) for item in text.notes),
            ),
            origin_label=ORIGIN_LABELS[info.from_cache],
            fallback_label=None,
            notice=ADAPTED_NOTICE,
        )
    if info.status == "fallback" and info.fallback_reason is not None:
        return AdaptationView(
            heading=FALLBACK_HEADING,
            text=None,
            origin_label=None,
            fallback_label=FALLBACK_LABELS[info.fallback_reason],
            notice=ADAPTED_NOTICE,
        )
    return None  # not_requested et not_eligible : rien à afficher pour cette remédiation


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
    warnings.extend(_probe_warnings(report))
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


def _remediation(
    info: RemediationInfo, labels: dict[str, str] = RELATION_LABELS
) -> RemediationView:
    return RemediationView(
        available=info.status == "available",
        relation=info.relation,
        relation_label=labels[info.relation],
        manual_verification=info.manual_verification_required,
        title=info.title,
        summary=info.summary,
        steps=tuple(info.steps),
        snippets=tuple(SnippetView(snippet.platform, snippet.code) for snippet in info.snippets),
        fixed_in=tuple(info.fixed_in),
        references=tuple(LinkView(url, safe_https_url(url)) for url in info.references),
        reviewed_on=info.reviewed_on,
        caveats=tuple(info.caveats),
        adaptation=_adaptation(info.adaptation),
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


def _ownership(info: OwnershipInfo) -> OwnershipView:
    """Statut, méthode, origine et dates ; jamais de jeton ni d'empreinte complète."""
    return OwnershipView(
        requested=info.status != "not_requested",
        status_label=OWNERSHIP_STATUS_LABELS[info.status],
        method_label=OWNERSHIP_METHOD_LABELS[info.method] if info.method else None,
        origin=info.origin,
        verified_at=info.verified_at,
        expires_at=info.expires_at,
        fingerprint=info.challenge_fingerprint,
        fingerprint_note=FINGERPRINT_NOTE,
    )


def _outcome_label(probe: ProbeInfo) -> str:
    if probe.outcome == "error":
        return ERROR_LABELS[probe.reason]
    return OUTCOME_LABELS[probe.outcome]


def _probe(probe: ProbeInfo) -> ProbeView:
    severity = probe.editorial_severity
    if severity is not None:
        severity_label = (
            f"{SEVERITY_LABELS[severity.level]} : classement éditorial de la base de remédiation "
            f"(entrée {severity.entry_id}), ce n'est pas un score CVSS"
        )
    elif probe.outcome == "exposed":
        severity_label = "aucun classement dans la base (pas de remédiation validée)"
    else:
        severity_label = "sans objet"
    return ProbeView(
        id=probe.id,
        title=PROBE_TITLES[probe.id],
        request=f"GET {probe.path}",
        response=f"HTTP {probe.status_code}"
        if probe.status_code is not None
        else "aucune réponse obtenue",
        outcome=probe.outcome,
        outcome_label=_outcome_label(probe),
        confidence_label=CONFIDENCE_LABELS[probe.confidence.value]
        if probe.confidence
        else "aucune conclusion",
        signature_label=SIGNATURE_LABELS[probe.signature] if probe.signature else "aucune",
        reason_label=REASON_LABELS[probe.reason],
        truncated_label="oui (corps coupé à la limite)" if probe.truncated else "non",
        severity_label=severity_label,
        remediation=_remediation(probe.remediation, PROBE_RELATION_LABELS)
        if probe.remediation
        else None,
    )


def _names(ids: Sequence[str]) -> str:
    return ", ".join(PROBE_TITLES[item] for item in ids)


def _probe_quality(report: Report) -> tuple[str, ...]:
    quality = report.data_quality.probes
    lines = [
        "Une sonde non exécutée ou sans conclusion n'est jamais présentée comme « non exposée »."
    ]
    if quality.budget_exhausted:
        lines.append("Budget de requêtes épuisé : les sondes suivantes n'ont pas été lancées.")
    if quality.halted:
        lines.append(
            "Sondes arrêtées avant la fin (limitation de débit, erreurs répétées ou durée)."
        )
    if quality.not_run:
        lines.append(f"Sondes non lancées : {_names(quality.not_run)}.")
    if quality.errors:
        lines.append(f"Sondes en erreur ou interrompues : {_names(quality.errors)}.")
    if quality.inconclusive:
        lines.append(f"Sondes non concluantes : {_names(quality.inconclusive)}.")
    return tuple(lines)


def _probes(info: ProbesInfo, report: Report) -> ProbesView:
    if info.status == "not_requested":
        return ProbesView(
            requested=False,
            status_label=(
                "non demandées (mode passif) : aucune conclusion n'est tirée de leur absence"
            ),
            budget_label=None,
            quality=(),
            items=(),
        )
    status = (
        "terminées : les trois sondes ont une conclusion"
        if info.status == "completed"
        else "partielles : au moins une sonde n'a pas de conclusion"
    )
    return ProbesView(
        requested=True,
        status_label=status,
        budget_label=f"{info.max_requests} requêtes au plus, nouvelles tentatives comprises",
        quality=_probe_quality(report),
        items=tuple(_probe(probe) for probe in info.results),
    )


def _probe_warnings(report: Report) -> list[str]:
    if report.probes.status == "not_requested":
        return []
    warnings: list[str] = []
    results = report.probes.results
    exposed = [item for item in results if item.outcome == "exposed"]
    if exposed:
        warnings.append(
            f"{len(exposed)} exposition(s) de configuration observée(s) par les sondes actives : "
            "voir la section dédiée. Une exposition observée ne prouve pas qu'elle a été exploitée."
        )
        missing = sum(1 for item in exposed if not item.editorial_severity)
        if missing:
            warnings.append(
                f"{missing} exposition(s) sans remédiation validée dans la base : aucune n'est "
                "déduite."
            )
    quality = report.data_quality.probes
    if not quality.complete:
        open_probes = [item.id for item in results if item.outcome in {"inconclusive", "error"}]
        warnings.append(
            f"Sondes actives partielles : pas de conclusion pour {_names(open_probes)}. "
            "L'exposition correspondante est inconnue, jamais « non exposée »."
        )
    if quality.budget_exhausted:
        warnings.append(
            "Budget de requêtes des sondes épuisé : certaines sondes n'ont pas été lancées."
        )
    if quality.halted:
        warnings.append(
            "Les sondes ont été arrêtées avant la fin (limitation de débit, erreurs répétées "
            "ou durée) : les sondes suivantes n'ont pas été lancées."
        )
    return warnings
