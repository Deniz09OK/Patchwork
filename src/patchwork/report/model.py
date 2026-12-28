"""Common report model (schema_version 4), the current version.

Version policy: any change to the structure (a field added, removed or renamed, a change of type
or of meaning) increments ``schema_version`` and publishes a new ``schemas/report-vN.schema.json``
file. The old schemas stay published and unchanged: a report of version N stays valid against
``report-vN.schema.json``. The models of versions 1, 2 and 3 are frozen in ``model_v1``,
``model_v2`` and ``model_v3``. A reader chooses the schema from ``schema_version`` and must refuse
an unknown version (see ``export.load_report``).

Version 4 has the structure of version 3: the same blocks, fields, types, constraints and
validations. Three things differ besides the number: the descriptions of the published schema, the
validation messages and the five fixed fallback warnings (``FALLBACK_WARNINGS``) are in English.
A version 3 report that contains a fallback warning is therefore not valid once renumbered to 4.

The blocks without any text come from ``model_v1`` and ``model_v2``; the others, and the blocks that
contain them, are declared here (a test compares them with the frozen ones). The knowledge base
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
    Fingerprint,
    Origin,
    OutcomeName,
    ProbeName,
    ProbePath,
    ReasonName,
    ScanInfo,
    SignatureName,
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
ModelName = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$")]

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
    reason: f"AI adaptation skipped: {cause}; the knowledge-base text is kept."
    for reason, cause in _FALLBACK_CAUSES.items()
}

# Same bounds as the validator of the model output (docs/ai.md, section 8).
MAX_ADAPTED_SUMMARY = 600
MAX_ADAPTED_STEP = 400
MAX_ADAPTED_NOTE = 300
MAX_ADAPTED_STEPS = 8
MAX_ADAPTED_NOTES = 3


class CvssInfo(_Model):
    """CVSS base score and its qualitative level (never an editorial severity)."""

    base_score: float
    rating: Literal["none", "low", "medium", "high", "critical"]


class OwnershipInfo(_Model):
    """Proof of ownership of the target, required before any active probe.

    ``not_requested``: passive mode, no proof requested. ``verified``: token published
    (``well-known`` file or ``meta`` tag). ``loopback_exempt``: loopback target, proof waived
    without a challenge. Neither the token, nor its hash, nor the published content appear in the
    report; ``challenge_fingerprint`` (12 characters) only identifies the challenge.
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
                raise ValueError("ownership not_requested: all the fields must be null")
            return self
        if any(item is None for item in values):
            raise ValueError("ownership: method, origin and dates are required")
        if self.status == "verified" and (
            self.method not in {"well-known", "meta"} or self.challenge_fingerprint is None
        ):
            raise ValueError(
                "ownership verified: well-known or meta method and fingerprint required"
            )
        if self.status == "loopback_exempt" and (
            self.method != "loopback" or self.challenge_fingerprint is not None
        ):
            raise ValueError("ownership loopback_exempt: loopback method, without fingerprint")
        if self.verified_at and self.expires_at and self.expires_at < self.verified_at:
            raise ValueError("ownership: expiry earlier than the verification")
        return self


class EditorialSeverity(_Model):
    """Editorial rating taken from the knowledge base entry: it is not a CVSS score."""

    level: Literal["info", "low", "medium", "high", "critical"]
    basis: Literal["knowledge-base"]
    entry_id: str


class AdaptedTextInfo(_Model):
    """Text generated by the AI and validated, **to be verified before use**.

    Prose only: never code, a snippet, a link or a version that is missing from the knowledge base
    entry. It neither replaces nor completes the knowledge base text, which stays in the
    remediation.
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
    """Result of the AI adaptation of a remediation.

    - ``not_requested``: the AI is not used in this report;
    - ``not_eligible``: the AI is used, but this remediation is not an available CVE or component
      remediation (no remediation, or configuration exposure);
    - ``adapted``: text generated and validated in ``text``; ``from_cache`` tells whether it comes
      from the local cache;
    - ``fallback``: the knowledge base text is kept; ``fallback_reason`` is a closed code and
      ``warning`` a fixed text. No provider message and no rejected text is published.
    """

    status: AdaptationStatus
    text: AdaptedTextInfo | None
    # null except for an adapted text.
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
    """Remediation from the validated knowledge base, possibly with an adapted text.

    ``match``: ``cve``, ``component``, ``config`` (exposure observed by a probe) or ``none``.
    ``relation``: ``direct`` (entry of the CVE, rule that cites this CVE, or entry of the probe),
    ``indirect`` (component rule that does not cite this CVE: to be verified), ``component``
    (remediation of a component, without a CVE) or ``none`` (no validated remediation yet).
    ``source``: ``kb`` (knowledge base text only) or ``kb+ai`` (the knowledge base, plus an adapted
    text in ``adaptation.text``). The fields for the text, the snippets, the versions and the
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
        """Only the available CVE and component remediations can be adapted."""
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


class ProbeQuality(_Model):
    """Quality of the probes; everything is null (or empty) if they were not requested."""

    requested: bool
    # True if the three probes have a conclusion (exposed or not_exposed).
    complete: bool | None
    # True if the global request budget was exhausted.
    budget_exhausted: bool | None
    # True if rate limiting, repeated errors or the duration stopped the probes.
    halted: bool | None
    not_run: list[ProbeName]
    errors: list[ProbeName]
    inconclusive: list[ProbeName]


class DataQuality(_Model):
    """What is missing or partial in this report, by data source."""

    crawl_complete: bool
    # null if the CVE correlation was not requested.
    cve_complete: bool | None
    probes: ProbeQuality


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
    ``completed`` (each eligible remediation has an adapted text) or ``partial`` (at least one
    fallback to the knowledge base text). The counts and the warnings are **computed** from the
    remediations of the report, never entered by hand. A fallback is neither a scan error nor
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


# No docstring on purpose: it would become the "description" of the published schema, which version
# 3 does not have.
class Report(_Model):
    schema_version: Literal[4]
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
