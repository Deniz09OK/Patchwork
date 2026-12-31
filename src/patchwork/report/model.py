"""Common report model (schema_version 5), the current version.

Version policy: any change to the structure (a field added, removed or renamed, a change of type
or of meaning) increments ``schema_version`` and publishes a new ``schemas/report-vN.schema.json``
file. The old schemas stay published and unchanged: a report of version N stays valid against
``report-vN.schema.json``. The models of versions 1 to 4 are frozen in ``model_v1`` to
``model_v4``. A reader chooses the schema from ``schema_version`` and must refuse
an unknown version (see ``export.load_report``).

Version 5 has the blocks of version 4, except for what follows:

- ``adaptation.text`` only has ``summary``: the AI explains the problem, and the steps are always
  the ones of the knowledge base;
- the name of a model can also contain ``@`` and ``~``, as LM Studio, Cloudflare and OpenRouter do;
- the five fixed fallback warnings (``FALLBACK_WARNINGS``) say "explanation".

A report without AI only has another number.

The unchanged blocks come from ``model_v1``, ``model_v2`` and ``model_v4``; the ones that contain a
remediation, a model name or a warning are declared here. The knowledge base
text (``summary``, ``steps``, ``snippets``...) is **never modified** by the adaptation: the
generated text only lives in ``adaptation.text``, flagged as to be verified. A rejected text, a
provider error or a server message never appears in the report: only a closed fallback code and a
fixed warning do.

Conventions: timestamps in UTC as ``YYYY-MM-DDThh:mm:ssZ``; dates as ``YYYY-MM-DD``; ``null`` means
"unknown, unavailable or not applicable", never ``false`` nor ``0`` by default.
"""

from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from patchwork.models import Confidence
from patchwork.report.model_v1 import (
    ComponentRef,
    CrawlErrorInfo,
    CveCorrelation,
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
    OutcomeName,
    ProbeName,
    ProbePath,
    ReasonName,
    ScanInfo,
    SignatureName,
)
from patchwork.report.model_v4 import (
    CvssInfo,
    DataQuality,
    EditorialSeverity,
    OwnershipInfo,
    ProbeQuality,
)
from patchwork.safety.catalog import MAX_PROBE_REQUESTS, PROBE_PATHS, ProbeId

__all__ = [
    "FALLBACK_WARNINGS",
    "NOT_REQUESTED",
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
    "FallbackReason",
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
ModelName = Annotated[str, Field(pattern=r"^[A-Za-z0-9@~][A-Za-z0-9._:/@~-]{0,99}$")]

# Fallback warnings: fixed texts, identical to those of the adaptation service (checked by a test).
# The report accepts no other text: nothing that a server or a model returns can enter it.
_FALLBACK_CAUSES: dict[str, str] = {
    "disabled": "AI is disabled",
    "unsafe_input": "some data of the entry cannot be sent to the model",
    "unavailable": "the AI provider is unavailable or returned an invalid response",
    "rejected": "the model response was rejected by the checks",
    "error": "the AI layer reported an error",
}
FALLBACK_WARNINGS: dict[str, str] = {
    reason: f"AI explanation skipped: {cause}; the knowledge-base text is kept."
    for reason, cause in _FALLBACK_CAUSES.items()
}

# Same bound as the validator of the model output (docs/ai.md, section 8).
MAX_ADAPTED_SUMMARY = 600


class AdaptedTextInfo(_Model):
    """Explanation written by the AI and checked, **to be verified**.

    Prose only: never code, a snippet, a link or a version that is missing from the knowledge base
    entry. It explains the problem in simple words: the steps are the ones of the remediation.
    """

    summary: Annotated[str, Field(min_length=1, max_length=MAX_ADAPTED_SUMMARY)]


class AdaptationInfo(_Model):
    """Result of the AI explanation of a remediation.

    - ``not_requested``: the AI is not used in this report;
    - ``not_eligible``: the AI is used, but this remediation is not an available CVE or component
      remediation (no remediation, or configuration exposure);
    - ``adapted``: the explanation is in ``text``; ``from_cache`` tells whether it comes
      from the local cache;
    - ``fallback``: there is no explanation, only the knowledge base text; ``fallback_reason`` is a
      closed code and ``warning`` a fixed text. No provider message and no rejected text is
      published.
    """

    status: AdaptationStatus
    text: AdaptedTextInfo | None
    # null except with an explanation.
    from_cache: bool | None
    fallback_reason: FallbackReason | None
    warning: str | None

    @model_validator(mode="after")
    def _coherent(self) -> Self:
        if self.status == "adapted":
            if self.text is None or self.from_cache is None:
                raise ValueError("adaptation adapted: text and origin (cache) required")
            if self.fallback_reason is not None or self.warning is not None:
                raise ValueError("adaptation adapted: neither fallback reason nor warning")
        elif self.status == "fallback":
            if self.fallback_reason is None or self.warning is None:
                raise ValueError("adaptation fallback: reason and warning required")
            if self.text is not None or self.from_cache is not None:
                raise ValueError("adaptation fallback: no generated text")
            if self.warning != FALLBACK_WARNINGS[self.fallback_reason]:
                raise ValueError("adaptation fallback: warning different from the fixed text")
        elif any(
            item is not None
            for item in (self.text, self.from_cache, self.fallback_reason, self.warning)
        ):
            raise ValueError(f"adaptation {self.status}: all the fields must be null")
        return self


NOT_REQUESTED = AdaptationInfo(
    status="not_requested", text=None, from_cache=None, fallback_reason=None, warning=None
)


class RemediationInfo(_Model):
    """Remediation from the validated knowledge base, possibly with an explanation.

    ``match``: ``cve``, ``component``, ``config`` (exposure observed by a probe) or ``none``.
    ``relation``: ``direct`` (entry of the CVE, rule that cites this CVE, or entry of the probe),
    ``indirect`` (component rule that does not cite this CVE: to be verified), ``component``
    (remediation of a component, without a CVE) or ``none`` (no validated remediation yet).
    ``source``: ``kb`` (knowledge base text only) or ``kb+ai`` (the knowledge base, plus an
    explanation in ``adaptation.text``). The fields for the text, the snippets, the versions and the
    references are **those of the knowledge base, unchanged**, whatever the state of the adaptation.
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
        """Only the available CVE and component remediations can be explained."""
        return self.status == "available" and self.match in {"cve", "component"}

    @model_validator(mode="after")
    def _coherent_adaptation(self) -> Self:
        status = self.adaptation.status
        if (self.source == "kb+ai") != (status == "adapted"):
            raise ValueError('remediation: source "kb+ai" if and only if there is an adapted text')
        if status in {"adapted", "fallback"} and not self.eligible:
            raise ValueError("remediation: only a CVE or component remediation can be adapted")
        if status == "not_eligible" and self.eligible:
            raise ValueError('remediation: an eligible remediation is never "not_eligible"')
        return self


class ComponentInfo(_Model):
    name: str
    version: str | None
    confidence: Confidence
    evidence: list[EvidenceInfo]
    # assessed: CVEs assessed; unassessed: NVD unavailable; not_applicable: no version, a partial
    # one, or no CPE; not_requested: CVE correlation not requested.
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
    # null: unknown information or unavailable source, never false or 0 by default.
    kev: bool | None
    epss: float | None
    remediation: RemediationInfo


class ProbeInfo(_Model):
    """Result of a probe: no content of the response, only closed codes."""

    id: ProbeName
    path: ProbePath
    # null only if no response was obtained (failed probe, budget, halt, not run).
    status_code: Annotated[int, Field(ge=100, le=599)] | None
    outcome: OutcomeName
    # Confirmed only if the signature is directly observed; null without a conclusion.
    confidence: Confidence | None
    signature: SignatureName | None
    reason: ReasonName
    truncated: bool
    # Not null only for an exposure whose knowledge base entry provides a rating.
    editorial_severity: EditorialSeverity | None
    # Not null only for an exposure: validated entry or explicit absence.
    remediation: RemediationInfo | None

    @model_validator(mode="after")
    def _coherent(self) -> Self:
        if PROBE_PATHS[ProbeId(self.id)] != self.path:
            raise ValueError("probe: path different from the one of the catalog")
        if self.reason not in REASONS_BY_OUTCOME[self.outcome]:
            raise ValueError("probe: reason incompatible with the outcome")
        if (self.status_code is None) != (self.reason in NO_RESPONSE_REASONS):
            raise ValueError("probe: null status if and only if there is no response")
        exposed = self.outcome == "exposed"
        if exposed != (self.signature is not None):
            raise ValueError("probe: signature required if and only if exposed")
        if self.signature is not None and self.signature not in SIGNATURES_BY_PROBE[self.id]:
            raise ValueError("probe: signature that does not belong to this probe")
        if exposed != (self.remediation is not None):
            raise ValueError("probe: remediation (or explicit absence) if and only if exposed")
        if self.outcome in {"exposed", "not_exposed"}:
            if self.confidence is None:
                raise ValueError("probe: confidence required for a conclusive outcome")
            if (self.confidence is Confidence.CONFIRMED) != exposed:
                raise ValueError('probe: "confirmed" is reserved for an observed signature')
        elif self.confidence is not None:
            raise ValueError("probe: no confidence without a conclusion")
        has_entry = self.remediation is not None and self.remediation.status == "available"
        if (self.editorial_severity is not None) != has_entry:
            raise ValueError("probe: editorial severity if and only if an entry is available")
        if self.editorial_severity is not None and self.remediation is not None:
            if self.editorial_severity.entry_id != self.remediation.entry_id:
                raise ValueError("probe: the editorial severity must cite the remediation entry")
        return self


def _conclusive(probe: ProbeInfo) -> bool:
    return probe.outcome in {"exposed", "not_exposed"}


class ProbesInfo(_Model):
    """Active probes. ``not_requested``: passive mode, no probe, therefore no conclusion.

    In active mode, ``results`` contains exactly the three probes of the catalog, in the order of
    the catalog; ``completed`` if they all have a conclusion (exposed or not_exposed), otherwise
    ``partial``.
    """

    status: Literal["not_requested", "completed", "partial"]
    # Global request budget of the probes; null in passive mode.
    max_requests: int | None
    results: list[ProbeInfo]

    @model_validator(mode="after")
    def _coherent(self) -> Self:
        if self.status == "not_requested":
            if self.results or self.max_requests is not None:
                raise ValueError("probes not_requested: neither results nor budget")
            return self
        if self.max_requests != MAX_PROBE_REQUESTS:
            raise ValueError("probes: budget different from the published budget")
        if tuple(item.id for item in self.results) != PROBE_ORDER:
            raise ValueError("probes: the three probes of the catalog are required, in order")
        complete = all(_conclusive(item) for item in self.results)
        if (self.status == "completed") != complete:
            raise ValueError("probes: status inconsistent with the results")
        return self


def probe_quality(probes: ProbesInfo) -> ProbeQuality:
    """Compute the quality of the probes from their results (never entered by hand)."""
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
    """Use of the AI in this report; everything is null (or empty) if it is not requested.

    ``not_requested``: no AI, all the remediations are those of the knowledge base. Otherwise
    ``completed`` (each eligible remediation has an explanation) or ``partial`` (at least one
    fallback to the knowledge base text alone). The counts and the warnings are **computed** from
    the remediations of the report, never entered by hand. A fallback is neither a scan error nor
    missing data: the knowledge base text is complete and remains the source of truth.
    """

    status: Literal["not_requested", "completed", "partial"]
    provider: Provider | None
    # null if the model is not known.
    model: ModelName | None
    # Available CVE or component remediations, counted once per component or finding.
    eligible: Annotated[int, Field(ge=0)] | None
    adapted: Annotated[int, Field(ge=0)] | None
    fallback: Annotated[int, Field(ge=0)] | None
    # Distinct, sorted fallback warnings; fixed texts only.
    warnings: list[str]

    @model_validator(mode="after")
    def _coherent(self) -> Self:
        counts = (self.eligible, self.adapted, self.fallback)
        if self.status == "not_requested":
            if any(item is not None for item in (self.provider, self.model, *counts)):
                raise ValueError("ai not_requested: all the fields must be null")
            if self.warnings:
                raise ValueError("ai not_requested: no warning")
            return self
        if self.provider is None or any(item is None for item in counts):
            raise ValueError("ai: provider and counts required")
        if self.eligible != (self.adapted or 0) + (self.fallback or 0):
            raise ValueError("ai: eligible different from adapted plus fallback")
        if (self.status == "partial") != bool(self.fallback):
            raise ValueError("ai: status inconsistent with the fallbacks")
        if self.warnings != sorted(set(self.warnings)):
            raise ValueError("ai: distinct and sorted warnings required")
        if not set(self.warnings) <= set(FALLBACK_WARNINGS.values()):
            raise ValueError("ai: warning outside the fixed texts")
        return self


def remediations_of(
    components: list[ComponentInfo], findings: list[FindingInfo], probes: ProbesInfo
) -> list[RemediationInfo]:
    found = [item.remediation for item in components] + [item.remediation for item in findings]
    return found + [item.remediation for item in probes.results if item.remediation is not None]


def ai_info(
    remediations: list[RemediationInfo], *, provider: str | None, model: str | None
) -> AiInfo:
    """Compute the ``ai`` block from the remediations (never entered by hand).

    ``provider`` is ``None`` when the AI is not requested.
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


# No docstring on purpose: it would become the "description" of the published schema, which the
# older versions do not have.
class Report(_Model):
    schema_version: Literal[5]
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
            raise ValueError(
                "report: active mode requires an ownership proof, passive mode does not"
            )
        if passive != (self.probes.status == "not_requested"):
            raise ValueError("report: active mode requires the probes, passive mode does not")
        expected = DataQuality(
            crawl_complete=not self.scan.crawl_interrupted,
            cve_complete=self.cve_correlation.complete,
            probes=probe_quality(self.probes),
        )
        if self.data_quality != expected:
            raise ValueError("report: data_quality inconsistent with the content of the report")
        remediations = remediations_of(self.components, self.findings, self.probes)
        requested = self.ai.status != "not_requested"
        # Each remediation is coherent on its own (eligible if and only if adapted or in fallback):
        # only the agreement with the ai block remains to be checked here.
        if any((item.adaptation.status != "not_requested") != requested for item in remediations):
            raise ValueError("report: adaptation status inconsistent with the ai block")
        if self.ai != ai_info(remediations, provider=self.ai.provider, model=self.ai.model):
            raise ValueError("report: ai inconsistent with the remediations of the report")
        return self
