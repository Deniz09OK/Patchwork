from patchwork.cve.http import PublicDataClient


class KEVClient(PublicDataClient):
    origin = "https://www.cisa.gov"
    source = "kev"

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
                    try:
                        scores[cve_id] = float(score)
                    except ValueError:
                        continue
        return scores
