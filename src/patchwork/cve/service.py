from collections.abc import Iterable

from patchwork.cve.correlate import component_cpe, correlate
from patchwork.cve.enrichment import EPSSClient, KEVClient
from patchwork.cve.nvd import NVDClient
from patchwork.models import CVE, Component, CVEFinding


class CVEService:
    def __init__(self, nvd: NVDClient, kev: KEVClient, epss: EPSSClient) -> None:
        self._nvd = nvd
        self._kev = kev
        self._epss = epss

    async def assess(self, components: Iterable[Component]) -> tuple[CVEFinding, ...]:
        by_component: list[tuple[Component, tuple[CVE, ...]]] = []
        for component in components:
            cpe = component_cpe(component, version=component.version)
            if cpe is None or component.version is None:
                continue
            by_component.append((component, await self._nvd.vulnerabilities(cpe)))

        exploited = await self._kev.known_exploited()
        cve_ids = frozenset(cve.id for _, cves in by_component for cve in cves)
        scores = await self._epss.scores(cve_ids)
        findings = [
            finding
            for component, cves in by_component
            for finding in correlate(component, cves, kev=exploited, epss=scores)
        ]
        return tuple(sorted(findings, key=lambda finding: (-finding.priority, finding.cve_id)))
