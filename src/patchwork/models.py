from dataclasses import dataclass
from datetime import date, datetime
from enum import StrEnum


class Confidence(StrEnum):
    CONFIRMED = "confirmed"
    PROBABLE = "probable"
    POSSIBLE = "possible"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class CPEMatch:
    criteria: str
    vulnerable: bool
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None


@dataclass(frozen=True, slots=True)
class ConfigurationNode:
    """Nœud de configuration NVD : combine ses correspondances et sous-nœuds avec AND ou OR."""

    operator: str
    negate: bool
    matches: tuple[CPEMatch, ...] = ()
    children: tuple["ConfigurationNode", ...] = ()


@dataclass(frozen=True, slots=True)
class CVE:
    id: str
    description: str
    cvss: float | None
    configurations: tuple[ConfigurationNode, ...]


@dataclass(frozen=True, slots=True)
class CVEFinding:
    cve_id: str
    description: str
    component: "Component"
    severity: Severity
    priority: int
    cvss: float | None
    kev: bool | None  # None : catalogue KEV indisponible, exploitation non vérifiée
    epss: float | None
    confidence: Confidence
    #: Why the CVE is only possible: what the NVD requires and a scan cannot check. Empty if sure.
    to_verify: tuple[str, ...] = ()


class RemediationMatch(StrEnum):
    """Origine d'une remédiation : CVE exacte, règle de composant, configuration ou rien."""

    CVE = "cve"
    COMPONENT = "component"
    CONFIG = "config"  # exposition de configuration, par identifiant de sonde exact
    NONE = "none"


@dataclass(frozen=True, slots=True)
class RemediationSnippet:
    platform: str
    code: str


@dataclass(frozen=True, slots=True)
class Remediation:
    """Remédiation issue de la base validée, jamais déduite ni inventée.

    ``caveats`` contient les mises en garde à afficher telles quelles (confiance, rétroportage,
    portée des avis, entrée ancienne). ``confidence`` est celle du résultat, jamais augmentée.
    """

    match: RemediationMatch
    entry_id: str | None
    title: str | None
    summary: str
    steps: tuple[str, ...]
    snippets: tuple[RemediationSnippet, ...]
    fixed_in: tuple[str, ...]
    references: tuple[str, ...]
    reviewed_on: date | None
    confidence: Confidence
    caveats: tuple[str, ...]
    source: str = "kb"
    # Sévérité éditoriale de l'entrée de la base (jamais un score CVSS) ; None sans entrée.
    severity: Severity | None = None
    # True if the component rule does not have the CVE of the result in its list: the remediation
    # is then indirect, and must not be presented as one that covers this CVE.
    indirect: bool = False

    @property
    def available(self) -> bool:
        return self.match is not RemediationMatch.NONE

    @property
    def needs_manual_verification(self) -> bool:
        return self.confidence is Confidence.POSSIBLE


@dataclass(frozen=True, slots=True)
class Evidence:
    url: str
    source: str
    detail: str


@dataclass(frozen=True, slots=True)
class Component:
    name: str
    version: str | None
    evidence: tuple[Evidence, ...]
    confidence: Confidence


@dataclass(frozen=True, slots=True)
class TLSMetadata:
    protocol_version: str
    cipher_suite: str
    certificate_verified: bool
    certificate_not_before: datetime | None
    certificate_not_after: datetime | None


@dataclass(frozen=True, slots=True)
class HttpObservation:
    url: str
    status_code: int
    headers: tuple[tuple[str, str], ...]
    content: bytes
    redirect_urls: tuple[str, ...]
    tls: TLSMetadata | None
    #: True if the compressed data of the page stops before its end: ``content`` is its beginning.
    unfinished: bool = False

    def header_values(self, name: str) -> tuple[str, ...]:
        normalized_name = name.lower()
        return tuple(value for key, value in self.headers if key == normalized_name)


@dataclass(frozen=True, slots=True)
class CookieObservation:
    name: str
    source_url: str
    domain: str | None
    path: str | None
    secure: bool
    http_only: bool
    same_site: str | None
    deleted: bool = False  # by the server: Max-Age of zero or less, or Expires in the past


class UnreadableReason(StrEnum):
    NO_EQUAL_SIGN = "no_equal_sign"
    EMPTY_NAME = "empty_name"


@dataclass(frozen=True, slots=True)
class UnreadableCookie:
    """A ``Set-Cookie`` header that gives no cookie. Its text is not kept: it can be a value."""

    source_url: str
    reason: UnreadableReason


@dataclass(frozen=True, slots=True)
class ReconObservation:
    http: HttpObservation
    cookies: tuple[CookieObservation, ...]
    unreadable_cookies: tuple[UnreadableCookie, ...] = ()
    #: What the page shows, found while the crawler reads it. None: the page is still to analyze.
    components: tuple[Component, ...] | None = None
