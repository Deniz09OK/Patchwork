"""Association des remédiations validées aux résultats.

Ordre de recherche : identifiant de CVE exact, puis règle de composant (nom + plage de versions),
sinon « pas encore de remédiation validée ». Une exposition de configuration se résout par
l'identifiant exact de sa sonde (``remediate_config``), sans correspondance approximative. Rien
n'est déduit au-delà du contenu de la base : pas de repli CWE, pas d'IA. Le résultat ne dépend
jamais de l'ordre de chargement des fichiers.
"""

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import date
from itertools import combinations
from pathlib import Path
from types import MappingProxyType

from packaging.version import InvalidVersion, Version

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

_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")

MANUAL_VERIFICATION_CAVEAT = (
    "À vérifier manuellement avant application : "
    + "la détection ou la corrélation n'est que « possible »."
)
VERSION_CAVEAT = (
    "Patchwork ne vérifie pas les correctifs installés : "
    "le numéro de version annoncé ne prouve pas l'état des correctifs."
)
BACKPORT_CAVEAT = (
    "Les distributions peuvent rétroporter des correctifs sans changer le numéro de version : "
    "vérifier l'état réel du paquet installé auprès de la distribution."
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
    "Les extraits sont des exemples minimaux inspirés de la documentation officielle, à adapter à "
    "votre configuration ; tester toute restriction d'accès sans couper le service. Une exposition "
    "observée ne prouve pas qu'elle a été exploitée."
)
SCOPE_CAVEAT = (
    "La version indiquée corrige les avis cités ; "
    + "elle ne garantit pas l'absence d'autres vulnérabilités."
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
            f"Règles de remédiation ambiguës pour le composant « {component} » : "
            f"« {first.id} » et « {second.id} » ont des plages de versions qui se chevauchent. "
            "Corriger la base : les plages d'un même composant doivent être disjointes."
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
                    raise KnowledgeBaseError(f"Entrée de CVE en double : {entry.id}.")
                cve_entries[entry.id] = entry
            elif isinstance(entry, ComponentEntry):
                rules.setdefault(entry.component, []).append(entry)
            else:  # entrée de configuration
                if entry.id in config_entries:
                    raise KnowledgeBaseError(f"Entrée de configuration en double : {entry.id}.")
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
            details = "; ".join(f"{issue.path} : {issue.message}" for issue in result.errors)
            raise KnowledgeBaseError(
                f"Base de remédiation invalide ({len(result.errors)} erreur(s)) : {details}",
                result.errors,
            )
        return cls((item.entry for item in result.entries), clock=clock)

    def remediate(self, finding: CVEFinding) -> Remediation:
        """Remédiation d'une CVE : entrée exacte d'abord, puis règle du composant."""
        component = finding.component
        entry = self._cve_entries.get(finding.cve_id)
        if entry is not None:
            return self._from_cve_entry(entry, component, finding.confidence)
        rule = self._applicable_rule(component)
        if rule is not None:
            return self._from_rule(rule, component, finding.confidence, finding.cve_id)
        return self._none(component, finding.confidence, finding.cve_id)

    def remediate_component(self, component: Component) -> Remediation:
        """Remédiation d'un composant détecté, sans CVE : règle de composant uniquement."""
        rule = self._applicable_rule(component)
        if rule is not None:
            return self._from_rule(rule, component, component.confidence, None)
        return self._none(component, component.confidence, None)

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
        if component.version is None:
            return None
        try:
            Version(component.version)
        except InvalidVersion:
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
                "L'entrée ne précise pas de version corrigée pour le composant "
                f"« {component.name} »."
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
        cited = set(_CVE_ID.findall(rule.summary))
        if cve_id is not None and cve_id not in cited:
            listed = ", ".join(sorted(cited))
            caveats.append(
                f"Cette règle de composant ne cite pas {cve_id} : la version indiquée corrige "
                + f"les avis cités ({listed}) et ne garantit pas la correction de {cve_id}."
            )
        caveats.extend((SCOPE_CAVEAT, VERSION_CAVEAT))
        if rule.backport_risk:
            caveats.append(BACKPORT_CAVEAT)
        indirect = cve_id is not None and cve_id not in cited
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
                f"Entrée non relue depuis {age} jours (dernière relecture : "
                f"{entry.last_reviewed.isoformat()}) : vérifier la source avant d'appliquer."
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
        subject = f"{component.name} {component.version}" if component.version else component.name
        target = f"{cve_id} sur {subject}" if cve_id else subject
        caveats = [MANUAL_VERIFICATION_CAVEAT] if confidence is Confidence.POSSIBLE else []
        return Remediation(
            match=RemediationMatch.NONE,
            entry_id=None,
            title=None,
            summary=(
                f"Pas encore de remédiation validée dans la base pour {target}. "
                "Aucune remédiation n'est déduite ni inventée : consulter les avis du projet ou "
                "de l'éditeur."
            ),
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
        subject = f"la sonde « {probe_id} »" if isinstance(probe_id, ProbeId) else "cette sonde"
        caveats = [MANUAL_VERIFICATION_CAVEAT] if confidence is Confidence.POSSIBLE else []
        return Remediation(
            match=RemediationMatch.NONE,
            entry_id=None,
            title=None,
            summary=(
                f"Pas encore de remédiation validée dans la base pour {subject}. "
                "Aucune remédiation n'est déduite ni inventée : consulter la documentation "
                "officielle du serveur."
            ),
            steps=(),
            snippets=(),
            fixed_in=(),
            references=(),
            reviewed_on=None,
            confidence=confidence,
            caveats=tuple(caveats),
        )
