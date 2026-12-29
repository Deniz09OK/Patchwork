"""Common view of the report, shared by the Markdown and HTML renderings.

All the information (warnings, labels, states of the sources) is computed here, once, from the
report model: the two formats cannot diverge. The strings that come from the target, the CVEs or
the knowledge base stay raw: they are escaped at rendering.
"""

import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass, replace

from patchwork.config import REQUEST_DURATION_SECONDS
from patchwork.cve.correlate import is_partial, not_compared
from patchwork.distributions import is_package_caveat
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
    "confirmed": "confirmed",
    "probable": "probable",
    "possible": "possible (to be verified manually)",
}
RATING_LABELS = {
    "none": "none",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}
RELATION_LABELS = {
    "direct": "Remediation that covers this CVE",
    "indirect": "Indirect remediation: component rule that does not cite this CVE, to be verified",
    "component": "Remediation for this component",
    "none": "No validated remediation yet",
}
#: The badge of a component that has nothing to fix, by ``cve_check``. It never says that the
#: component is safe: only what this scan looked for.
NOTHING_TO_FIX_LABELS = {
    "assessed": "No CVE found for this version",
    "unassessed": "CVEs not checked",
    "not_applicable": "Not compared with the CVEs",
    "not_requested": "CVEs not checked",
}
NOTHING_TO_FIX_SUMMARIES = {
    "assessed": "No CVE of NVD matches this version. The most recent ones can be missing.",
    "unassessed": "NVD gave no usable data for this component. Scan the site again later.",
    "not_applicable": (
        "Patchwork did not look for the CVEs of this component: {reason}. Read the advisories of "
        "the project or of the vendor."
    ),
    "not_requested": "This scan ran without --check-cve: it did not look for any CVE.",
}
PROBE_RELATION_LABELS = {
    **RELATION_LABELS,
    "direct": "Remediation specific to this exposure (knowledge base entry)",
}
MODE_LABELS = {
    "passive": "passive (ordinary GET and HEAD requests)",
    "active-safe": (
        "active-safe (passive crawl, then three active probes after the proof of ownership)"
    ),
}
PROBE_TITLES = {
    "git-head": "Git repository: /.git/HEAD",
    "server-status": "Apache status page: /server-status",
    "directory-listing": "Directory listing: /",
}
#: How the summary names an exposure inside a sentence.
EXPOSURE_NAMES = {
    "git-head": "the Git repository (/.git/HEAD)",
    "server-status": "the Apache status page (/server-status)",
    "directory-listing": "the directory listing (/)",
}
TO_FIX_NOTE = (
    "Components with CVEs, the most urgent first. The fixes that Patchwork knows are in "
    '"Detected components" and "Known vulnerabilities (CVE)" below.'
)
# Libellés distincts : une sonde non exécutée n'a jamais celui de « non exposé ».
OUTCOME_LABELS = {
    "exposed": "EXPOSED",
    "not_exposed": "not exposed",
    "inconclusive": "inconclusive",
}
ERROR_LABELS = {
    "server_error": "SERVER ERROR (no conclusion)",
    "probe_failed": "PROBE INTERRUPTED (no conclusion)",
    "probes_halted": "PROBE NOT RUN (probes halted)",
    "budget_exhausted": "PROBE NOT RUN (request budget exhausted)",
    "not_run": "PROBE NOT RUN",
}
REASON_LABELS = {
    "signature_observed": "signature observed directly",
    "access_refused": "access refused by the server (401 or 403)",
    "not_found": "resource not found (404 or 410)",
    "signature_absent": "complete response without the expected signature",
    "not_html": "content that is not an HTML page",
    "redirect_not_followed": "redirect not followed: the final response was not observed",
    "unexpected_status": "unexpected HTTP status",
    "server_error": "server error (5xx)",
    "truncated": "response truncated before the end of the signature",
    "binary_content": "binary content",
    "undecodable": "content unreadable in its character set",
    "unsupported_charset": "character set not supported",
    "unexpected_layout": "unexpected structure",
    "probe_failed": "the probe could not be sent or completed",
    "budget_exhausted": "request budget exhausted before this probe",
    "probes_halted": "probes halted before this probe (rate limiting, errors or duration)",
    "not_run": "no result recorded for this probe",
}
#: Replaces the label of ``signature_absent`` when the address answers with a redirect.
REDIRECT_ABSENT_LABEL = "redirect to another page of the site: no listing at this address"
#: Replaces the label of ``signature_absent`` when the body was cut: the response is not complete.
TRUNCATED_ABSENT_LABEL = "body cut, but the part that was read rules the expected signature out"
SIGNATURE_LABELS = {
    "git-head-ref": "Git HEAD file (branch reference)",
    "git-head-detached": "Git HEAD file (direct commit)",
    "apache-server-status": "Apache status page (mod_status)",
    "directory-listing-nginx": "nginx directory listing",
    "directory-listing-apache": "Apache directory listing",
    "directory-listing-python": "Python directory listing (http.server)",
    "directory-listing-iis": "IIS directory listing",
}
SEVERITY_LABELS = {
    "info": "information",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}
OWNERSHIP_STATUS_LABELS = {
    "not_requested": "not requested (passive mode)",
    "verified": "verified: the challenge was published on the target",
    "loopback_exempt": "proof waived: loopback target, no verification request",
}
OWNERSHIP_METHOD_LABELS = {
    "well-known": "file /.well-known/patchwork-verify.txt",
    "meta": "meta tag patchwork-verify in the head of the home page",
    "loopback": "loopback exemption (no challenge)",
}
FINGERPRINT_NOTE = (
    "short identifier of the challenge; neither the token nor its full hash is shown in the report"
)
ACTIVE_LIMITS = (
    "The active probes are a closed catalog of three GET requests without parameters, sent "
    "only after a proof of ownership; they do not exploit any vulnerability.",
    "An observed exposure does not prove that it was exploited; a probe without a conclusion "
    "does not prove the absence of an exposure.",
    "The editorial severity of an exposure comes from the validated remediation knowledge "
    "base; it is not a CVSS score and it has no numeric priority.",
)
# Adaptation par IA : libellés fixes. Le rendu n'affiche jamais le texte d'un serveur ni d'un
# modèle rejeté : seulement ces libellés, choisis d'après un code fermé du rapport.
AI_STATUS_LABELS = {
    "completed": "completed: no fallback",
    "partial": "partial: at least one remediation kept the knowledge base text",
}
ADAPTED_HEADING = "AI-adapted text: generated, to be verified before use"
ADAPTED_NOTICE = (
    "AI-generated text: it does not replace the knowledge base text above, which remains the "
    "only source of truth. Verify before any use."
)
FALLBACK_HEADING = "Knowledge base text kept: AI adaptation not applied"
FALLBACK_LABELS = {
    "disabled": "AI disabled",
    "unsafe_input": "a piece of the input could not be sent to the model",
    "unavailable": "AI provider unavailable or invalid response",
    "rejected": "model response rejected by the checks",
    "error": "AI layer error",
}
ORIGIN_LABELS = {
    True: "read back from the local cache",
    False: "generated during this scan",
}
AI_SECTION_NOTICE = (
    "The AI-adapted text is shown under the knowledge base text of each remediation concerned, "
    "flagged as generated and to be verified before use. The remediation knowledge base "
    "remains the only source of truth."
)
AI_LIMITS = (
    "The AI-adapted text does not come from the validated knowledge base: it is generated from "
    "an entry of the knowledge base and checked by strict rules, but no rule detects a "
    "misinterpretation expressed in prose. It remains to be verified before use.",
)
SOURCE_NAMES = {"nvd": "NVD", "kev": "CISA KEV", "epss": "FIRST EPSS"}
KEV_UNAVAILABLE = "unknown (CISA KEV source unavailable)"
CVE_CHECK_LABELS = {
    "assessed": "CVEs assessed",
    "unassessed": "CVEs not assessed (NVD unavailable)",
    "not_applicable": "no CVE correlation possible",  # the reason is added
    "not_requested": "CVE correlation not requested",
}
NVD_DELAY = (
    "NVD can take weeks or months to link a recent CVE to a product: such a CVE can be missing "
    "here, even if it is already public."
)
GENERAL_LIMITS = (
    "The CVEs come from NVD, which links some of them to a product weeks or months after their "
    "publication: the most recent ones can be missing.",
    'A match by version is "probable": it does not prove exploitability.',
    "A fixed version that is shown does not prove that the fix is installed: distributions "
    "can backport fixes without changing the version number, and Patchwork does not check the "
    "installed fixes.",
    "A component remediation fixes the advisories it cites; it does not guarantee the absence "
    "of other vulnerabilities.",
    "The priority combines KEV, EPSS and the CVSS score; it is not a risk score.",
    "The remediations come from the validated knowledge base of the project, reviewed by "
    "humans; none is inferred or generated.",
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
class ToFixView:
    """One line of the summary: a component that has at least one CVE."""

    component: str
    cves: str
    exploited: str
    fixed_in: str
    with_remediation: str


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
    exposures: str | None
    to_fix: tuple[ToFixView, ...]
    to_fix_note: str
    correlation_requested: bool
    nvd_delay: str
    nothing_found: str
    sources: tuple[SourceView, ...]
    unassessed: tuple[str, ...]
    page_issues: tuple[PageIssueView, ...]
    crawl_interrupted: bool
    components: tuple[ComponentView, ...]
    findings: tuple[FindingView, ...]
    general_limits: tuple[str, ...]


def build_view(report: Report) -> ReportView:
    findings = tuple(_finding(finding, report) for finding in report.findings)
    with_cves = _with_cves(report)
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
        exposures=_exposures(report),
        to_fix=_to_fix(report),
        to_fix_note=TO_FIX_NOTE,
        correlation_requested=report.cve_correlation.requested,
        nvd_delay=NVD_DELAY,
        nothing_found=_nothing_found(report),
        sources=_sources(report),
        unassessed=_unassessed(report),
        page_issues=tuple(
            PageIssueView(item.url, item.message, item.fatal)
            for item in report.scan.pages_not_explored
        ),
        crawl_interrupted=report.scan.crawl_interrupted,
        components=tuple(_component(component, with_cves) for component in report.components),
        findings=findings,
        general_limits=_general_limits(report),
    )


def _exposures(report: Report) -> str | None:
    """The sentence of the summary that names the confirmed exposures, if there are any."""
    names = [EXPOSURE_NAMES[item.id] for item in report.probes.results if item.outcome == "exposed"]
    if not names:
        return None
    *first, last = names
    listed = f"{', '.join(first)} and {last}" if first else last
    count = f"{len(names)} exposures are" if first else "1 exposure is"
    return f'{count} confirmed: {listed}. See "Active probes" below.'


def _to_fix(report: Report) -> tuple[ToFixView, ...]:
    """One line for each component that has a CVE, in the order of its most urgent one."""
    # The version alone, never "or later": a later version of another branch can be vulnerable.
    fixed_in = {
        (item.name, item.version): ", ".join(item.remediation.fixed_in)
        for item in report.components
        if item.remediation.relation == "component"
    }
    found: dict[tuple[str, str | None], list[FindingInfo]] = {}
    for finding in report.findings:  # the most urgent first
        found.setdefault((finding.component.name, finding.component.version), []).append(finding)
    return tuple(
        ToFixView(
            component=_label(*component),
            cves=str(len(cves)),
            exploited=KEV_UNAVAILABLE
            if any(item.kev is None for item in cves)
            else str(sum(item.kev is True for item in cves)),
            fixed_in=fixed_in.get(component, "unknown to Patchwork"),
            with_remediation=(
                f"{sum(item.remediation.relation == 'direct' for item in cves)} of {len(cves)}"
            ),
        )
        for component, cves in found.items()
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
        f"{info.eligible} adaptable remediation(s): {info.adapted} adapted by the AI, "
        f"{info.fallback} kept on the knowledge base text; "
        f"{not_eligible} not adaptable (no validated remediation or configuration "
        "exposure)"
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
    if not version:
        return f"{name} (unknown version)"
    return f"{name} {version}" + (" (partial version)" if is_partial(name, version) else "")


def _unassessed(report: Report) -> tuple[str, ...]:
    """The components that were not compared with the CVEs, each one with the reason."""
    reasons = {
        (item.name, item.version): "NVD data missing or incomplete"
        if item.cve_check == "unassessed"
        else _not_compared(item)
        for item in report.components
        if item.cve_check in {"unassessed", "not_applicable"}
    }
    return tuple(
        f"{name}: {reason}" if version is None else f"{name} {version}: {reason}"
        for (name, version), reason in reasons.items()
    )


def _not_compared(component: ComponentInfo) -> str:
    """Why Patchwork does not compare this component, whatever the NVD answers."""
    return not_compared(component.name, component.version) or "not compared"


def _nothing_found(report: Report) -> str:
    """The sentence of the CVE part without any result: nothing found, or nothing compared."""
    if not report.scan.pages_explored:
        return "Not analyzed: no page was explored."
    checks = {component.cve_check for component in report.components}
    if "assessed" in checks:
        return "No applicable CVE was found for the assessed components."
    if not checks:
        reason = "no component was detected."
    elif "unassessed" in checks:
        reason = "NVD gave no usable data. The next section names each component."
    else:
        reason = "Patchwork cannot compare these components. The next section says why."
    return f"Nothing was compared with the CVEs: {reason}"


def _limits(report: Report) -> tuple[str, ...]:
    limits = report.scan.limits
    return (
        f"{limits.requests_per_second:g} request(s) per second, "
        f"{limits.max_concurrent_requests} simultaneous connection(s)",
        f"{limits.max_pages} page(s) at most, depth {limits.max_depth}",
        f"timeout per request {limits.request_timeout_seconds:g} s without receiving data, "
        f"{REQUEST_DURATION_SECONDS} s in total, "
        f"scan duration {limits.scan_duration_seconds} s, "
        f"response limited to {limits.max_response_bytes / 2**20:g} MiB",
        "private addresses allowed (local lab)"
        if report.scan.allow_private
        else "non-public addresses refused",
    )


def _source_view(name: str, status: SourceStatus) -> SourceView:
    display = SOURCE_NAMES[name]
    if status.status == "stale":
        label = f"{display}: STALE data, fetched on {status.stale_since}"
    elif status.status == "unavailable":
        label = f"{display}: UNAVAILABLE"
    elif status.status == "not_queried":
        label = f"{display}: not queried"
    else:
        label = f"{display}: fresh data"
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
    if not report.scan.pages_explored:
        warnings.append(
            "No page was explored: the technologies of the target and their CVEs were not "
            "analyzed. The absence of a result does not mean the absence of a vulnerability."
        )
    correlation = report.cve_correlation
    if not correlation.requested:
        warnings.append(
            "CVE correlation was not requested: this report does not assess any known "
            "vulnerability and the absence of a result does not mean the absence of a "
            "vulnerability."
        )
    for name, status in (
        ("nvd", correlation.sources.nvd),
        ("kev", correlation.sources.kev),
        ("epss", correlation.sources.epss),
    ):
        display = SOURCE_NAMES[name]
        if status.status == "stale":
            warnings.append(
                f"Stale {display} data (fetched on {status.stale_since}): it was used for lack "
                "of an available source and is not up to date."
            )
        elif status.status == "unavailable":
            consequence = {
                "nvd": "no CVE could be assessed.",
                "kev": "active exploitation could not be verified.",
                "epss": "the exploitation probabilities are unknown.",
            }[name]
            warnings.append(f"{display} unavailable: {consequence}")
    for kind, check in (
        ("not assessed for lack of NVD data", "unassessed"),
        ("that Patchwork cannot compare with the CVEs", "not_applicable"),
    ):
        labels = [
            _label(item.name, item.version) for item in report.components if item.cve_check == check
        ]
        if labels:
            warnings.append(
                f"Components {kind}: {', '.join(labels)}. The absence of CVEs shown does not "
                "apply to them."
            )
    with_cves = _with_cves(report)
    warnings.extend(
        caveat
        for item in report.components
        if (item.name, item.version) in with_cves
        for caveat in item.remediation.caveats
        if is_package_caveat(caveat)
    )
    incomplete = sum(1 for finding in report.findings if not finding.priority.complete)
    if incomplete:
        warnings.append(
            f"{incomplete} result(s) with an incomplete priority: KEV or EPSS was missing, the "
            "value is a lower bound."
        )
    manual = sum(
        1 for finding in report.findings if finding.remediation.manual_verification_required
    )
    if manual:
        warnings.append(
            f"{manual} result(s) to be verified manually: confidence is possible or "
            "remediation is indirect."
        )
    missing = sum(1 for finding in report.findings if finding.remediation.status == "none")
    if missing:
        warnings.append(
            f"{missing} result(s) without a validated remediation in the knowledge base: none "
            "is inferred."
        )
    warnings.extend(_probe_warnings(report))
    if report.scan.crawl_interrupted:
        warnings.append("The results are partial.")
    if report.scan.pages_not_explored:
        warnings.append(
            f"{len(report.scan.pages_not_explored)} page(s) not explored, or only partly: "
            "see the dedicated section."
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


def _with_cves(report: Report) -> set[tuple[str, str | None]]:
    """The name and the version of each component that has at least one CVE."""
    return {(item.component.name, item.component.version) for item in report.findings}


def _component(component: ComponentInfo, with_cves: set[tuple[str, str | None]]) -> ComponentView:
    cve_check = CVE_CHECK_LABELS[component.cve_check]
    if component.cve_check == "not_applicable":
        cve_check += f" ({_not_compared(component)})"
    remediation = _remediation(component.remediation)
    if not remediation.available and (component.name, component.version) not in with_cves:
        remediation = _nothing_to_fix(component, remediation)
    return ComponentView(
        heading=_label(component.name, component.version),
        confidence_label=CONFIDENCE_LABELS[component.confidence.value],
        cve_check_label=cve_check,
        evidence=tuple(EvidenceView(e.url, e.source, e.detail) for e in component.evidence),
        remediation=remediation,
    )


def _nothing_to_fix(component: ComponentInfo, remediation: RemediationView) -> RemediationView:
    """Without any CVE, the lack of a remediation is not a problem: the badge is neutral.

    What is to be verified is then the detection, which has its own line. The JSON does not change.
    """
    check = component.cve_check
    return replace(
        remediation,
        relation="neutral",
        relation_label=NOTHING_TO_FIX_LABELS[check],
        manual_verification=False,
        summary=NOTHING_TO_FIX_SUMMARIES[check].format(reason=_not_compared(component)),
        caveats=(),
    )


def _finding(finding: FindingInfo, report: Report) -> FindingView:
    sources = report.cve_correlation.sources
    cvss = (
        f"{finding.cvss.base_score:.1f} (CVSS level: {RATING_LABELS[finding.cvss.rating]})"
        if finding.cvss
        else "no CVSS score"
    )
    if finding.kev is None:
        kev = KEV_UNAVAILABLE
    else:
        kev = "yes, actively exploited (CISA KEV catalog)" if finding.kev else "not listed"
    if finding.epss is not None:
        epss = f"{finding.epss:.3f}"
    elif sources.epss.status == "unavailable":
        epss = "unknown (FIRST EPSS source unavailable)"
    else:
        epss = "no published score"
    priority = str(finding.priority.value)
    if not finding.priority.complete:
        missing = " and ".join(SOURCE_NAMES[name] for name in finding.priority.missing_inputs)
        priority += f" (incomplete: {missing} missing)"
    link = nvd_url(finding.id)
    return FindingView(
        id=finding.id,
        nvd=LinkView(f"{finding.id} on the NVD", link) if link else None,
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


def _reason_label(probe: ProbeInfo) -> str:
    if probe.reason == "signature_absent":
        if probe.status_code != 200:
            return REDIRECT_ABSENT_LABEL
        if probe.truncated:
            return TRUNCATED_ABSENT_LABEL
    return REASON_LABELS[probe.reason]


def _probe(probe: ProbeInfo) -> ProbeView:
    severity = probe.editorial_severity
    if severity is not None:
        severity_label = (
            f"{SEVERITY_LABELS[severity.level]}: editorial ranking from the remediation "
            f"knowledge base (entry {severity.entry_id}), it is not a CVSS score"
        )
    elif probe.outcome == "exposed":
        severity_label = "no ranking in the knowledge base (no validated remediation)"
    else:
        severity_label = "not applicable"
    return ProbeView(
        id=probe.id,
        title=PROBE_TITLES[probe.id],
        request=f"GET {probe.path}",
        response=f"HTTP {probe.status_code}"
        if probe.status_code is not None
        else "no response obtained",
        outcome=probe.outcome,
        outcome_label=_outcome_label(probe),
        confidence_label=CONFIDENCE_LABELS[probe.confidence.value]
        if probe.confidence
        else "no conclusion",
        signature_label=SIGNATURE_LABELS[probe.signature] if probe.signature else "none",
        reason_label=_reason_label(probe),
        truncated_label="yes (body cut before its end)" if probe.truncated else "no",
        severity_label=severity_label,
        remediation=_remediation(probe.remediation, PROBE_RELATION_LABELS)
        if probe.remediation
        else None,
    )


def _names(ids: Sequence[str]) -> str:
    return ", ".join(PROBE_TITLES[item] for item in ids)


def _probe_quality(report: Report) -> tuple[str, ...]:
    quality = report.data_quality.probes
    lines = ['A probe that was not run or has no conclusion is never presented as "not exposed".']
    if quality.budget_exhausted:
        lines.append("Request budget exhausted: the following probes were not run.")
    if quality.halted:
        lines.append("Probes halted before the end (rate limiting, repeated errors or duration).")
    if quality.not_run:
        lines.append(f"Probes not run: {_names(quality.not_run)}.")
    if quality.errors:
        lines.append(f"Probes in error or interrupted: {_names(quality.errors)}.")
    if quality.inconclusive:
        lines.append(f"Inconclusive probes: {_names(quality.inconclusive)}.")
    return tuple(lines)


def _probes(info: ProbesInfo, report: Report) -> ProbesView:
    if info.status == "not_requested":
        return ProbesView(
            requested=False,
            status_label=(
                "not requested (passive mode): no conclusion is drawn from their absence"
            ),
            budget_label=None,
            quality=(),
            items=(),
        )
    status = (
        "completed: the three probes have a conclusion"
        if info.status == "completed"
        else "partial: at least one probe has no conclusion"
    )
    return ProbesView(
        requested=True,
        status_label=status,
        budget_label=f"{info.max_requests} requests at most, retries included",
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
            f"{len(exposed)} configuration exposure(s) observed by the active probes: see the "
            "dedicated section. An observed exposure does not prove that it was exploited."
        )
        missing = sum(1 for item in exposed if not item.editorial_severity)
        if missing:
            warnings.append(
                f"{missing} exposure(s) without a validated remediation in the knowledge base: "
                "none is inferred."
            )
    quality = report.data_quality.probes
    if not quality.complete:
        open_probes = [item.id for item in results if item.outcome in {"inconclusive", "error"}]
        warnings.append(
            f"Partial active probes: no conclusion for {_names(open_probes)}. "
            'The corresponding exposure is unknown, never "not exposed".'
        )
    if quality.budget_exhausted:
        warnings.append("Probe request budget exhausted: some probes were not run.")
    if quality.halted:
        warnings.append(
            "The probes were halted before the end (rate limiting, repeated errors or "
            "duration): the following probes were not run."
        )
    return warnings
