from collections.abc import Iterable
from dataclasses import dataclass, field

from patchwork.cve.correlate import component_cpes, correlate, finding_order, not_compared
from patchwork.cve.enrichment import EPSSClient, KEVClient
from patchwork.cve.errors import IncompleteDataError, PublicDataError
from patchwork.cve.nvd import NVDClient
from patchwork.models import CVE, Component, CVEFinding


@dataclass(frozen=True, slots=True)
class CVEAssessment:
    """Résultat d'une corrélation, avec l'état explicite de chaque source."""

    findings: tuple[CVEFinding, ...]
    assessed: tuple[Component, ...] = ()
    # Composants dont les CVE n'ont pas pu être évaluées : NVD indisponible, données absentes. Un
    # composant que Patchwork ne compare pas (``not_compared``) n'y figure pas : rien ne manque.
    unassessed: tuple[Component, ...] = ()
    # Sous-ensemble de ``unassessed`` : NVD a répondu, mais son résultat est incomplet ou incohérent
    # (pagination interrompue). Aucune CVE partielle n'est conservée pour ces composants.
    incomplete: tuple[Component, ...] = ()
    kev_available: bool = True
    epss_available: bool = True
    # Sources servies depuis un cache périmé -> date de récupération (epoch, UTC).
    stale_sources: dict[str, float] = field(default_factory=dict)

    @property
    def complete(self) -> bool:
        """Vrai si chaque composant évaluable l'a été (même avec KEV/EPSS indisponibles)."""
        return not self.unassessed


class CVEService:
    def __init__(self, nvd: NVDClient, kev: KEVClient, epss: EPSSClient) -> None:
        self._nvd = nvd
        self._kev = kev
        self._epss = epss

    async def assess(self, components: Iterable[Component]) -> CVEAssessment:
        by_component: list[tuple[Component, tuple[CVE, ...]]] = []
        unassessed: list[Component] = []
        incomplete: list[Component] = []
        for component in components:
            if not_compared(component.name, component.version) is not None:
                continue
            cpes = component_cpes(component, version=component.version)
            try:
                # Each name is required: without one of them, the list of the CVEs is partial.
                answers = [await self._nvd.vulnerabilities(cpe) for cpe in cpes]
                by_component.append((component, _without_duplicates(answers)))
            except PublicDataError as error:
                # Sans donnée NVD (fraîche ou, si autorisé, périmée) on ne peut rien affirmer
                # pour ce composant, mais les autres restent évalués.
                unassessed.append(component)
                if isinstance(error, IncompleteDataError):
                    incomplete.append(component)

        exploited: frozenset[str] | None
        try:
            exploited = await self._kev.known_exploited()
        except PublicDataError:
            exploited = None
        cve_ids = frozenset(cve.id for _, cves in by_component for cve in cves)
        scores: dict[str, float] = {}
        epss_available = True
        try:
            scores = await self._epss.scores(cve_ids)
        except PublicDataError:
            epss_available = False

        findings = [
            finding
            for component, cves in by_component
            for finding in correlate(component, cves, kev=exploited, epss=scores)
        ]
        stale_sources = {
            client.source: client.stale_since
            for client in (self._nvd, self._kev, self._epss)
            if client.stale_since is not None
        }
        return CVEAssessment(
            findings=tuple(sorted(findings, key=finding_order)),
            assessed=tuple(component for component, _ in by_component),
            unassessed=tuple(unassessed),
            incomplete=tuple(incomplete),
            kev_available=exploited is not None,
            epss_available=epss_available,
            stale_sources=stale_sources,
        )


def _without_duplicates(answers: Iterable[tuple[CVE, ...]]) -> tuple[CVE, ...]:
    """The CVEs of several names of one product. The NVD can file a CVE under more than one."""
    return tuple({cve.id: cve for answer in answers for cve in answer}.values())
