"""Association des remédiations validées aux résultats.

Ordre de recherche : identifiant de CVE exact, puis règle de composant (nom + plage de versions),
sinon « pas encore de remédiation validée ». Une exposition de configuration se résout par
l'identifiant exact de sa sonde (``remediate_config``), sans correspondance approximative. Rien
n'est déduit au-delà du contenu de la base : pas de repli CWE, pas d'IA. Le résultat ne dépend
jamais de l'ordre de chargement des fichiers.
"""

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import date
from itertools import combinations
from pathlib import Path
from types import MappingProxyType

from packaging.version import Version

from patchwork.cve.correlate import is_partial, is_reason_to_verify
from patchwork.distributions import package_caveat
from patchwork.models import (
    Component,
    Confidence,
    CVEFinding,
    Remediation,
    RemediationMatch,
    RemediationSnippet,
)
from patchwork.remediation.loader import default_knowledge_root
from patchwork.remediation.schema import (
    ComponentEntry,
    ConfigEntry,
    CVEEntry,
    KnowledgeEntry,
    VersionRange,
)
from patchwork.remediation.validate import STALE_AFTER_DAYS, Issue, validate_knowledge_base
from patchwork.safety.catalog import ProbeId

# A caveat names the CVEs of a rule up to this number. Beyond, it only says how many there are.
MAX_LISTED_CVES = 5

MANUAL_VERIFICATION_CAVEAT = (
    "To be verified manually before applying: "
    + "the detection or the correlation is rated only as possible."
)
VERSION_CAVEAT = (
    "Patchwork does not check the installed fixes: "
    "the advertised version number does not prove the state of the fixes."
)
BACKPORT_CAVEAT = (
    "Distributions can backport fixes without changing the version number: "
    "check the actual state of the installed package with the distribution."
)
# Association fixe sonde -> entrée de configuration : aucune recherche par similarité.
PROBE_ENTRY_IDS: Mapping[ProbeId, str] = MappingProxyType(
    {
        ProbeId.GIT_HEAD: "EXP-GIT-HEAD",
        ProbeId.SERVER_STATUS: "EXP-SERVER-STATUS",
        ProbeId.DIRECTORY_LISTING: "EXP-DIR-LISTING",
    }
)
CONFIG_CAVEAT = (
    "The snippets are minimal examples inspired by the official documentation, to be adapted to "
    "your configuration; test any access restriction without cutting off the service. An observed "
    "exposure does not prove that it was exploited."
)
SCOPE_CAVEAT = (
    "The indicated version fixes the cited advisories; "
    + "it does not guarantee the absence of other vulnerabilities."
)


_UNCITED = "This component rule does not cite "


def is_caveat_of_one_cve(text: str) -> bool:
    """Says whether a caveat speaks of a single CVE, and not of the fix or of the component."""
    return text.startswith(_UNCITED) or is_reason_to_verify(text)


def no_remediation_yet(name: str, version: str | None, subject: str | None = None) -> str:
    """The summary without a validated remediation. ``subject``: a CVE, or several ones."""
    component = f"{name} {version}" if version else name
    if is_partial(name, version):
        component += " (partial version)"
    target = f"{subject} on {component}" if subject else component
    return (
        f"No validated remediation yet in the knowledge base for {target}. No remediation is "
        "deduced or invented: consult the advisories of the project or of the vendor."
    )


class KnowledgeBaseError(Exception):
    """Base de remédiation invalide : aucune remédiation ne doit être produite."""

    def __init__(self, message: str, issues: tuple[Issue, ...] = ()) -> None:
        super().__init__(message)
        self.issues = issues


class AmbiguousRulesError(KnowledgeBaseError):
    """Deux règles du même composant ont des plages de versions qui se chevauchent."""

    def __init__(self, component: str, first: ComponentEntry, second: ComponentEntry) -> None:
        super().__init__(
            f"Ambiguous remediation rules for the component {component}: "
            f"{first.id} and {second.id} have overlapping version ranges. "
            "Fix the knowledge base: the ranges of the same component must be disjoint."
        )
        self.component = component
        self.rule_ids = (first.id, second.id)


@dataclass(frozen=True, slots=True)
class _Bound:
    version: Version
    inclusive: bool


def _lower(version_range: VersionRange) -> _Bound | None:
    if version_range.version_start_including:
        return _Bound(Version(version_range.version_start_including), True)
    if version_range.version_start_excluding:
        return _Bound(Version(version_range.version_start_excluding), False)
    return None


def _upper(version_range: VersionRange) -> _Bound | None:
    if version_range.version_end_including:
        return _Bound(Version(version_range.version_end_including), True)
    if version_range.version_end_excluding:
        return _Bound(Version(version_range.version_end_excluding), False)
    return None


def ranges_overlap(first: VersionRange, second: VersionRange) -> bool:
    """Vrai si une version (supposée dense) peut appartenir aux deux plages."""
    lowers = [bound for bound in (_lower(first), _lower(second)) if bound is not None]
    uppers = [bound for bound in (_upper(first), _upper(second)) if bound is not None]
    if not lowers or not uppers:
        return True  # au moins un côté est ouvert sur l'infini : les plages se rejoignent
    low = max(lowers, key=lambda bound: (bound.version, not bound.inclusive))
    high = min(uppers, key=lambda bound: (bound.version, bound.inclusive))
    if low.version < high.version:
        return True
    return low.version == high.version and low.inclusive and high.inclusive


def _cited(cves: Sequence[str]) -> str:
    return ", ".join(cves) if len(cves) <= MAX_LISTED_CVES else f"{len(cves)} CVEs"


class RemediationEngine:
    def __init__(
        self,
        entries: Iterable[KnowledgeEntry],
        *,
        clock: Callable[[], date] = date.today,
    ) -> None:
        self._clock = clock
        cve_entries: dict[str, CVEEntry] = {}
        rules: dict[str, list[ComponentEntry]] = {}
        config_entries: dict[str, ConfigEntry] = {}
        for entry in sorted(entries, key=lambda item: item.id):
            if isinstance(entry, CVEEntry):
                if entry.id in cve_entries:
                    raise KnowledgeBaseError(f"Duplicate CVE entry: {entry.id}.")
                cve_entries[entry.id] = entry
            elif isinstance(entry, ComponentEntry):
                rules.setdefault(entry.component, []).append(entry)
            else:  # entrée de configuration
                if entry.id in config_entries:
                    raise KnowledgeBaseError(f"Duplicate configuration entry: {entry.id}.")
                config_entries[entry.id] = entry
        for component, component_rules in rules.items():
            for first, second in combinations(component_rules, 2):
                if ranges_overlap(first.affected, second.affected):
                    raise AmbiguousRulesError(component, first, second)
        self._cve_entries = cve_entries
        self._config_entries = config_entries
        self._rules = {name: tuple(items) for name, items in rules.items()}

    @classmethod
    def from_knowledge_base(
        cls,
        root: Path | None = None,
        *,
        clock: Callable[[], date] = date.today,
    ) -> "RemediationEngine":
        """Charge la base embarquée dans le paquet (ou celle du dépôt en développement)."""
        result = validate_knowledge_base(
            default_knowledge_root() if root is None else root, today=clock()
        )
        if not result.valid:
            details = "; ".join(f"{issue.path}: {issue.message}" for issue in result.errors)
            raise KnowledgeBaseError(
                f"Invalid remediation knowledge base ({len(result.errors)} error(s)): {details}",
                result.errors,
            )
        return cls((item.entry for item in result.entries), clock=clock)

    def remediate(self, finding: CVEFinding) -> Remediation:
        """Remédiation d'une CVE : entrée exacte d'abord, puis règle du composant.

        If the CVE is to be verified, the caveats begin with the reason.
        """
        remediation = self._remediate(finding)
        reasons = tuple(f"{reason}." for reason in finding.to_verify)
        return replace(remediation, caveats=reasons + remediation.caveats)

    def _remediate(self, finding: CVEFinding) -> Remediation:
        component = finding.component
        entry = self._cve_entries.get(finding.cve_id)
        if entry is not None:
            return self._from_cve_entry(entry, component, finding.confidence)
        rule = self._applicable_rule(component)
        if rule is not None:
            return self._from_rule(rule, component, finding.confidence, finding.cve_id)
        return self._none(component, finding.confidence, finding.cve_id)

    def remediate_component(self, component: Component) -> Remediation:
        """Remédiation d'un composant détecté, sans CVE : règle de composant uniquement.

        If its version comes from the package of a distribution, the caveats begin with it.
        """
        rule = self._applicable_rule(component)
        remediation = (
            self._none(component, component.confidence, None)
            if rule is None
            else self._from_rule(rule, component, component.confidence, None)
        )
        package = package_caveat(component)
        if package is None:
            return remediation
        return replace(remediation, caveats=(package, *remediation.caveats))

    def remediate_config(
        self, probe_id: ProbeId, confidence: Confidence = Confidence.CONFIRMED
    ) -> Remediation:
        """Remédiation d'une exposition observée par une sonde : identifiant exact uniquement.

        ``confidence`` est celle du résultat de la sonde et n'est jamais augmentée. Sans entrée
        validée pour cet identifiant (ou pour une valeur qui n'est pas un ``ProbeId``), le
        résultat est « pas encore de remédiation validée » : rien n'est déduit.
        """
        entry_id = PROBE_ENTRY_IDS.get(probe_id) if isinstance(probe_id, ProbeId) else None
        entry = None if entry_id is None else self._config_entries.get(entry_id)
        if entry is None:
            return self._none_config(probe_id, confidence)
        caveats = self._caveats(entry, confidence)
        caveats.append(CONFIG_CAVEAT)
        return self._build(RemediationMatch.CONFIG, entry, (), confidence, caveats)

    def _applicable_rule(self, component: Component) -> ComponentEntry | None:
        if component.version is None or is_partial(component.name, component.version):
            return None
        try:
            Version(component.version)
        except ValueError:  # InvalidVersion, or more than 4300 digits
            return None
        matching = [
            rule
            for rule in self._rules.get(component.name, ())
            if rule.affected.contains(component.version)
        ]
        # Les plages d'un même composant sont disjointes (vérifié à la construction).
        return matching[0] if matching else None

    def _from_cve_entry(
        self, entry: CVEEntry, component: Component, confidence: Confidence
    ) -> Remediation:
        fixed = sorted(
            {item.version for item in entry.fixed_in if item.component == component.name},
            key=Version,
        )
        caveats = self._caveats(entry, confidence)
        if fixed:
            caveats.extend((SCOPE_CAVEAT, VERSION_CAVEAT))
        else:
            caveats.append(
                f"The entry does not state a fixed version for the component {component.name}."
            )
        return self._build(RemediationMatch.CVE, entry, tuple(fixed), confidence, caveats)

    def _from_rule(
        self,
        rule: ComponentEntry,
        component: Component,
        confidence: Confidence,
        cve_id: str | None,
    ) -> Remediation:
        caveats = self._caveats(rule, confidence)
        indirect = cve_id is not None and cve_id not in rule.cves
        if indirect:
            cited = _cited(rule.cves)
            caveats.append(
                f"{_UNCITED}{cve_id}: the indicated version fixes "
                + f"the cited advisories ({cited}) and does not guarantee that {cve_id} is fixed."
            )
        caveats.extend((SCOPE_CAVEAT, VERSION_CAVEAT))
        if rule.backport_risk:
            caveats.append(BACKPORT_CAVEAT)
        return self._build(
            RemediationMatch.COMPONENT, rule, (rule.fixed_in,), confidence, caveats, indirect
        )

    def _caveats(self, entry: KnowledgeEntry, confidence: Confidence) -> list[str]:
        caveats: list[str] = []
        if confidence is Confidence.POSSIBLE:
            caveats.append(MANUAL_VERIFICATION_CAVEAT)
        age = (self._clock() - entry.last_reviewed).days
        if age > STALE_AFTER_DAYS:
            caveats.append(
                f"Entry not reviewed for {age} days (last review: "
                f"{entry.last_reviewed.isoformat()}): check the source before applying."
            )
        return caveats

    @staticmethod
    def _build(
        match: RemediationMatch,
        entry: KnowledgeEntry,
        fixed_in: tuple[str, ...],
        confidence: Confidence,
        caveats: list[str],
        indirect: bool = False,
    ) -> Remediation:
        return Remediation(
            match=match,
            entry_id=entry.id,
            title=entry.title,
            summary=entry.summary,
            steps=tuple(entry.steps),
            snippets=tuple(
                RemediationSnippet(platform=snippet.platform, code=snippet.code)
                for snippet in entry.snippets
            ),
            fixed_in=fixed_in,
            references=tuple(entry.references),
            reviewed_on=entry.last_reviewed,
            confidence=confidence,
            caveats=tuple(caveats),
            indirect=indirect,
            severity=entry.severity,
        )

    @staticmethod
    def _none(component: Component, confidence: Confidence, cve_id: str | None) -> Remediation:
        caveats = [MANUAL_VERIFICATION_CAVEAT] if confidence is Confidence.POSSIBLE else []
        return Remediation(
            match=RemediationMatch.NONE,
            entry_id=None,
            title=None,
            summary=no_remediation_yet(component.name, component.version, cve_id),
            steps=(),
            snippets=(),
            fixed_in=(),
            references=(),
            reviewed_on=None,
            confidence=confidence,
            caveats=tuple(caveats),
        )

    @staticmethod
    def _none_config(probe_id: object, confidence: Confidence) -> Remediation:
        subject = f"the probe {probe_id}" if isinstance(probe_id, ProbeId) else "this probe"
        caveats = [MANUAL_VERIFICATION_CAVEAT] if confidence is Confidence.POSSIBLE else []
        return Remediation(
            match=RemediationMatch.NONE,
            entry_id=None,
            title=None,
            summary=(
                f"No validated remediation yet in the knowledge base for {subject}. "
                "No remediation is deduced or invented: consult the official documentation "
                "of the server."
            ),
            steps=(),
            snippets=(),
            fixed_in=(),
            references=(),
            reviewed_on=None,
            confidence=confidence,
            caveats=tuple(caveats),
        )
