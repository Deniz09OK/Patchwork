"""Conversion explicite des résultats du pipeline vers le modèle de rapport.

Les dataclasses du pipeline (``models.py``) ne sont pas migrées : ce module est la seule frontière
vers les modèles Pydantic du rapport.
"""

from collections.abc import Callable, Iterable, Sequence
from datetime import UTC, datetime
from typing import Literal, cast

from patchwork import __version__
from patchwork.config import ScanLimits
from patchwork.cve.service import CVEAssessment
from patchwork.exposure.interpret import ProbeResult, Reason, failed
from patchwork.models import (
    Component,
    Confidence,
    CVEFinding,
    Evidence,
    Remediation,
    RemediationMatch,
    Severity,
)
from patchwork.recon.crawler import CrawlResult
from patchwork.remediation.engine import RemediationEngine
from patchwork.report.model import (
    ComponentInfo,
    ComponentRef,
    CrawlErrorInfo,
    CveCorrelation,
    CvssInfo,
    DataQuality,
    DataSources,
    EditorialSeverity,
    EvidenceInfo,
    FindingInfo,
    LimitsInfo,
    OwnershipInfo,
    PriorityInfo,
    ProbeInfo,
    ProbePath,
    ProbesInfo,
    RemediationInfo,
    Report,
    ScanInfo,
    SnippetInfo,
    SourceStatus,
    ToolInfo,
    probe_quality,
)
from patchwork.report.sanitize import sanitize_text, sanitize_url
from patchwork.safety.catalog import MAX_PROBE_REQUESTS, PROBE_PATHS, ProbeId
from patchwork.safety.ownership import OwnershipProof

# Preuves dont le détail est une URL de ressource : les paramètres de requête sont retirés.
_URL_EVIDENCE_SOURCES = frozenset({"html:script-src", "html:asset-url"})

Rating = Literal["none", "low", "medium", "high", "critical"]
CveCheck = Literal["assessed", "unassessed", "not_applicable", "not_requested"]
Relation = Literal["direct", "indirect", "component", "none"]
MatchName = Literal["cve", "component", "config", "none"]
MissingInput = Literal["epss", "kev"]

_RATINGS: dict[Severity, Rating] = {
    Severity.INFO: "none",
    Severity.LOW: "low",
    Severity.MEDIUM: "medium",
    Severity.HIGH: "high",
    Severity.CRITICAL: "critical",
}


_MATCH_NAMES: dict[RemediationMatch, MatchName] = {
    RemediationMatch.CVE: "cve",
    RemediationMatch.COMPONENT: "component",
    RemediationMatch.CONFIG: "config",
    RemediationMatch.NONE: "none",
}


def _timestamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_report(
    *,
    target: str,
    limits: ScanLimits,
    allow_private: bool,
    crawl: CrawlResult,
    components: Iterable[Component],
    assessment: CVEAssessment | None,
    engine: RemediationEngine,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    tool_version: str = __version__,
    correlation_requested: bool = False,
    ownership: OwnershipProof | None = None,
    probe_results: Sequence[ProbeResult] | None = None,
) -> Report:
    """Construit le rapport v2 (``assessment`` vaut None si la corrélation CVE n'est pas demandée).

    Le mode actif exige ``ownership`` (preuve délivrée par la vérification) et ``probe_results`` ;
    sans eux le rapport est passif et ses blocs ``ownership`` et ``probes`` sont ``not_requested``.
    Une sonde absente de ``probe_results`` est notée « non lancée » : jamais « non exposée ».
    """
    if (ownership is None) != (probe_results is None):
        raise ValueError("Le mode actif exige à la fois la preuve de propriété et les sondes.")
    ordered_components = sorted(components, key=_component_key)
    scan = _scan_info(target, limits, allow_private, crawl, active=ownership is not None)
    correlation = _correlation_info(assessment, correlation_requested)
    probes = _probes_info(probe_results, engine)
    return Report(
        schema_version=2,
        generated_at=_timestamp(clock()),
        tool=ToolInfo(name="patchwork", version=tool_version),
        scan=scan,
        ownership=_ownership_info(ownership),
        components=[
            _component_info(component, assessment, engine, correlation_requested)
            for component in ordered_components
        ],
        cve_correlation=correlation,
        findings=_findings(assessment, engine),
        probes=probes,
        data_quality=DataQuality(
            crawl_complete=not scan.crawl_interrupted,
            cve_complete=correlation.complete,
            probes=probe_quality(probes),
        ),
    )


def _component_key(component: Component) -> tuple[str, str]:
    return component.name, component.version or ""


def _scan_info(
    target: str, limits: ScanLimits, allow_private: bool, crawl: CrawlResult, *, active: bool
) -> ScanInfo:
    return ScanInfo(
        target=sanitize_url(target),
        mode="active-safe" if active else "passive",
        allow_private=allow_private,
        limits=LimitsInfo(**limits.model_dump()),
        pages_explored=len(crawl.observations),
        pages_not_explored=[
            CrawlErrorInfo(
                url=sanitize_url(error.url),
                message=sanitize_text(error.message),
                fatal=error.fatal,
            )
            for error in sorted(crawl.errors, key=lambda item: (item.url, item.message))
        ],
        crawl_interrupted=crawl.interrupted,
    )


def _evidence_info(evidence: Evidence) -> EvidenceInfo:
    detail = (
        sanitize_url(evidence.detail)
        if evidence.source in _URL_EVIDENCE_SOURCES
        else sanitize_text(evidence.detail)
    )
    return EvidenceInfo(url=sanitize_url(evidence.url), source=evidence.source, detail=detail)


def _component_info(
    component: Component,
    assessment: CVEAssessment | None,
    engine: RemediationEngine,
    correlation_requested: bool,
) -> ComponentInfo:
    # Après nettoyage des URL, deux preuves peuvent devenir identiques : on les fusionne.
    evidence = sorted(
        {_evidence_info(item) for item in component.evidence},
        key=lambda item: (item.url, item.source, item.detail),
    )
    return ComponentInfo(
        name=component.name,
        version=component.version,
        confidence=component.confidence,
        evidence=evidence,
        cve_check=_cve_check(component, assessment, correlation_requested),
        remediation=_remediation_info(
            engine.remediate_component(component), component.confidence, for_finding=False
        ),
    )


def _cve_check(
    component: Component, assessment: CVEAssessment | None, correlation_requested: bool
) -> CveCheck:
    if assessment is None:
        # Demandée mais non lancée (aucun composant) : rien n'est évaluable.
        return "not_applicable" if correlation_requested else "not_requested"
    if component in assessment.unassessed:
        return "unassessed"
    if component in assessment.assessed:
        return "assessed"
    return "not_applicable"


def _ref(component: Component) -> ComponentRef:
    return ComponentRef(name=component.name, version=component.version)


def _correlation_info(
    assessment: CVEAssessment | None, correlation_requested: bool
) -> CveCorrelation:
    if assessment is None:
        not_queried = SourceStatus(status="not_queried", stale_since=None)
        return CveCorrelation(
            requested=correlation_requested,
            complete=True if correlation_requested else None,
            unassessed_components=[],
            sources=DataSources(nvd=not_queried, kev=not_queried, epss=not_queried),
        )
    stale = assessment.stale_sources

    def source(name: str, *, available: bool, queried: bool = True) -> SourceStatus:
        if not queried:
            return SourceStatus(status="not_queried", stale_since=None)
        if not available:
            return SourceStatus(status="unavailable", stale_since=None)
        if name in stale:
            return SourceStatus(status="stale", stale_since=_timestamp(_from_epoch(stale[name])))
        return SourceStatus(status="fresh", stale_since=None)

    nvd_queried = bool(assessment.assessed or assessment.unassessed)
    nvd_available = bool(assessment.assessed) or not assessment.unassessed
    return CveCorrelation(
        requested=True,
        complete=assessment.complete,
        unassessed_components=sorted(
            (_ref(component) for component in assessment.unassessed),
            key=lambda ref: (ref.name, ref.version or ""),
        ),
        sources=DataSources(
            nvd=source("nvd", available=nvd_available, queried=nvd_queried),
            kev=source("kev", available=assessment.kev_available),
            epss=source(
                "epss", available=assessment.epss_available, queried=bool(assessment.findings)
            ),
        ),
    )


def _from_epoch(value: float) -> datetime:
    return datetime.fromtimestamp(value, UTC)


def _findings(assessment: CVEAssessment | None, engine: RemediationEngine) -> list[FindingInfo]:
    if assessment is None:
        return []
    ordered = sorted(
        assessment.findings,
        key=lambda finding: (
            -finding.priority,
            finding.cve_id,
            finding.component.name,
            finding.component.version or "",
        ),
    )
    return [_finding_info(finding, assessment, engine) for finding in ordered]


def _finding_info(
    finding: CVEFinding, assessment: CVEAssessment, engine: RemediationEngine
) -> FindingInfo:
    missing: list[MissingInput] = []
    if not assessment.epss_available:
        missing.append("epss")
    if not assessment.kev_available:
        missing.append("kev")
    return FindingInfo(
        id=finding.cve_id,
        kind="cve",
        description=finding.description,
        component=_ref(finding.component),
        confidence=finding.confidence,
        cvss=_cvss(finding),
        priority=PriorityInfo(
            value=finding.priority,
            complete=not missing,
            missing_inputs=missing,
        ),
        kev=finding.kev,
        epss=finding.epss,
        remediation=_remediation_info(
            engine.remediate(finding), finding.confidence, for_finding=True
        ),
    )


def _cvss(finding: CVEFinding) -> CvssInfo | None:
    if finding.cvss is None:
        return None  # pas de score : aucune sévérité n'est affichée comme si elle en venait d'un
    return CvssInfo(base_score=finding.cvss, rating=_RATINGS[finding.severity])


def _remediation_info(
    remediation: Remediation, confidence: Confidence, *, for_finding: bool
) -> RemediationInfo:
    relation: Relation
    if not remediation.available:
        relation = "none"
    elif remediation.match is RemediationMatch.CONFIG:
        relation = "direct"
    elif not for_finding:
        relation = "component"
    elif remediation.indirect:
        relation = "indirect"
    else:
        relation = "direct"
    return RemediationInfo(
        status="available" if remediation.available else "none",
        match=_MATCH_NAMES[remediation.match],
        relation=relation,
        source="kb",
        entry_id=remediation.entry_id,
        title=remediation.title,
        summary=remediation.summary,
        steps=list(remediation.steps),
        snippets=[
            SnippetInfo(platform=snippet.platform, code=snippet.code)
            for snippet in remediation.snippets
        ],
        fixed_in=list(remediation.fixed_in),
        references=list(remediation.references),
        reviewed_on=remediation.reviewed_on.isoformat() if remediation.reviewed_on else None,
        confidence=confidence,
        manual_verification_required=remediation.needs_manual_verification
        or (remediation.available and remediation.indirect),
        caveats=list(remediation.caveats),
    )


def _ownership_info(proof: OwnershipProof | None) -> OwnershipInfo:
    """Seuls l'origine, la méthode, les dates et l'empreinte courte du défi sont publiés."""
    if proof is None:
        return OwnershipInfo(
            status="not_requested",
            method=None,
            origin=None,
            verified_at=None,
            expires_at=None,
            challenge_fingerprint=None,
        )
    return OwnershipInfo(
        status="loopback_exempt" if proof.status == "loopback_exempt" else "verified",
        method=proof.method.value,
        origin=str(proof.origin),
        verified_at=_timestamp(proof.verified_at),
        expires_at=_timestamp(proof.expires_at),
        challenge_fingerprint=proof.fingerprint,
    )


def _probes_info(results: Sequence[ProbeResult] | None, engine: RemediationEngine) -> ProbesInfo:
    if results is None:
        return ProbesInfo(status="not_requested", max_requests=None, results=[])
    by_probe: dict[ProbeId, ProbeResult] = {}
    for result in results:
        if result.probe_id in by_probe:
            raise ValueError(f"Résultat en double pour la sonde {result.probe_id.value}.")
        by_probe[result.probe_id] = result
    # Une sonde sans résultat n'a pas été lancée : jamais « non exposée ».
    infos = [
        _probe_info(by_probe.get(probe) or failed(probe, Reason.NOT_RUN), engine)
        for probe in ProbeId
    ]
    complete = all(item.outcome in {"exposed", "not_exposed"} for item in infos)
    return ProbesInfo(
        status="completed" if complete else "partial",
        max_requests=MAX_PROBE_REQUESTS,
        results=infos,
    )


def _probe_info(result: ProbeResult, engine: RemediationEngine) -> ProbeInfo:
    remediation: RemediationInfo | None = None
    severity: EditorialSeverity | None = None
    if result.outcome.value == "exposed":
        guidance = engine.remediate_config(
            result.probe_id, result.confidence or Confidence.CONFIRMED
        )
        remediation = _remediation_info(guidance, guidance.confidence, for_finding=True)
        if guidance.available and guidance.severity is not None and guidance.entry_id:
            severity = EditorialSeverity(
                level=guidance.severity.value, basis="knowledge-base", entry_id=guidance.entry_id
            )
    return ProbeInfo(
        id=result.probe_id.value,
        path=cast(ProbePath, PROBE_PATHS[result.probe_id]),  # chemin fixe du catalogue
        status_code=result.status_code,
        outcome=result.outcome.value,
        confidence=result.confidence,
        signature=result.signature.value if result.signature else None,
        reason=result.reason.value,
        truncated=result.truncated,
        editorial_severity=severity,
        remediation=remediation,
    )
