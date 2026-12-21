"""Common report model (schema_version 4), the current version.

Version policy: any change to the structure (a field added, removed or renamed, a change of type
or of meaning) increments ``schema_version`` and publishes a new ``schemas/report-vN.schema.json``
file. The old schemas stay published and unchanged: a report of version N stays valid against
``report-vN.schema.json``. The models of versions 1, 2 and 3 are frozen in ``model_v1``,
``model_v2`` and ``model_v3``. A reader chooses the schema from ``schema_version`` and must refuse
an unknown version (see ``export.load_report``).

Version 4 is version 3 with a new number and nothing else: the same blocks, the same fields, the
same rules. Every block of version 3 is reused from ``model_v3``; only ``Report`` is declared
again, with ``schema_version`` equal to 4. A consumer that requires ``schema_version`` 3 must
accept 4 (version 3 stays published, and readable by ``export.load_report``). The fixed texts and
the descriptions of the published schema are translated to English in the next versions of this
module.
"""

from typing import Literal

from patchwork.report.model_v3 import (
    FALLBACK_WARNINGS,
    NOT_REQUESTED,
    AdaptationInfo,
    AdaptedTextInfo,
    AiInfo,
    ComponentInfo,
    ComponentRef,
    CrawlErrorInfo,
    CveCorrelation,
    CvssInfo,
    DataQuality,
    DataSources,
    EditorialSeverity,
    EvidenceInfo,
    FallbackReason,
    FindingInfo,
    LimitsInfo,
    OwnershipInfo,
    PriorityInfo,
    ProbeInfo,
    ProbePath,
    ProbeQuality,
    ProbesInfo,
    RemediationInfo,
    ScanInfo,
    SnippetInfo,
    SourceStatus,
    ToolInfo,
    ai_info,
    probe_quality,
    remediations_of,
)
from patchwork.report.model_v3 import Report as _ReportV3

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


# No docstring on purpose: a docstring would become the "description" of the published schema, which
# must differ from the schema of version 3 by the version number only. The validation of the report
# (modes, probes, data quality, AI block) is inherited from the model of version 3.
class Report(_ReportV3):
    # Narrows the type of the parent (Literal[3]) to Literal[4]: the one field that changes.
    schema_version: Literal[4]  # type: ignore[assignment]
