import math

from patchwork.cve.http import PublicDataClient


class KEVClient(PublicDataClient):
    origin = "https://www.cisa.gov"
    source = "kev"
    # Flux complet du catalogue : 1 980 560 octets pour 1850 entrées (mesuré le 2026-12-17), +0,2 Mo
    # par an environ. 8 Mio laissent une marge d'un facteur 4 sans accepter une réponse démesurée.
    max_response_bytes = 8 * 1024 * 1024

    async def known_exploited(self) -> frozenset[str]:
        payload = await self._get_object(
            "/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            {},
        )
        vulnerabilities = payload.get("vulnerabilities", [])
        if not isinstance(vulnerabilities, list):
            return frozenset()
        return frozenset(
            item["cveID"]
            for item in vulnerabilities
            if isinstance(item, dict) and isinstance(item.get("cveID"), str)
        )


class EPSSClient(PublicDataClient):
    origin = "https://api.first.org"
    source = "epss"
    min_interval_seconds = 1.0
    # Un lot de 100 CVE pèse environ 9 300 octets (mesuré le 2026-12-17) : 1 Mio est très large.
    max_response_bytes = 1024 * 1024

    async def scores(self, cve_ids: frozenset[str]) -> dict[str, float]:
        scores: dict[str, float] = {}
        ordered_ids = sorted(cve_ids)
        for offset in range(0, len(ordered_ids), 100):
            payload = await self._get_object(
                "/data/v1/epss",
                {"cve": ",".join(ordered_ids[offset : offset + 100])},
            )
            data = payload.get("data", [])
            if not isinstance(data, list):
                continue
            for item in data:
                if not isinstance(item, dict):
                    continue
                cve_id = item.get("cve")
                score = item.get("epss")
                if isinstance(cve_id, str) and isinstance(score, str):
                    probability = _probability(score)
                    if probability is not None:
                        scores[cve_id] = probability
        return scores


def _probability(raw: str) -> float | None:
    """Probabilité EPSS : un nombre fini entre 0 et 1 inclus, sinon None (valeur ignorée)."""
    try:
        value = float(raw)
    except ValueError:
        return None
    return value if math.isfinite(value) and 0.0 <= value <= 1.0 else None
