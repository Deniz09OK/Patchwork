from typing import Any

import httpx

from patchwork.cve.cache import SQLiteCache
from patchwork.cve.http import PublicDataClient
from patchwork.models import CVE, CPEMatch

# Limites publiées par NVD : 5 requêtes / 30 s sans clé API, 50 requêtes / 30 s avec clé.
INTERVAL_WITHOUT_API_KEY_SECONDS = 6.0
INTERVAL_WITH_API_KEY_SECONDS = 0.6


class NVDClient(PublicDataClient):
    origin = "https://services.nvd.nist.gov"
    source = "nvd"

    def __init__(
        self,
        cache: SQLiteCache,
        *,
        api_key: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        **options: Any,
    ) -> None:
        headers = {"apiKey": api_key} if api_key else None
        options.setdefault(
            "min_interval_seconds",
            INTERVAL_WITH_API_KEY_SECONDS if api_key else INTERVAL_WITHOUT_API_KEY_SECONDS,
        )
        super().__init__(cache, transport=transport, headers=headers, **options)

    async def vulnerabilities(self, cpe_name: str) -> tuple[CVE, ...]:
        payload = await self._get_object(
            "/rest/json/cves/2.0",
            {"cpeName": cpe_name},
        )
        vulnerabilities = payload.get("vulnerabilities", [])
        if not isinstance(vulnerabilities, list):
            return ()
        return tuple(
            parsed
            for item in vulnerabilities
            if isinstance(item, dict) and (parsed := _parse_cve(item)) is not None
        )


def _parse_cve(item: dict[str, Any]) -> CVE | None:
    raw_cve = item.get("cve")
    if not isinstance(raw_cve, dict) or not isinstance(raw_cve.get("id"), str):
        return None
    descriptions = raw_cve.get("descriptions", [])
    description = ""
    if isinstance(descriptions, list):
        description = next(
            (
                entry["value"]
                for entry in descriptions
                if isinstance(entry, dict)
                and entry.get("lang") == "en"
                and isinstance(entry.get("value"), str)
            ),
            "",
        )
    matches: list[CPEMatch] = []
    configurations = raw_cve.get("configurations", [])
    if isinstance(configurations, list):
        for configuration in configurations:
            if isinstance(configuration, dict):
                _collect_matches(configuration.get("nodes", []), matches)
    return CVE(
        id=raw_cve["id"],
        description=description,
        cvss=_cvss(raw_cve.get("metrics", {})),
        matches=tuple(matches),
    )


def _collect_matches(nodes: object, matches: list[CPEMatch]) -> None:
    if not isinstance(nodes, list):
        return
    for node in nodes:
        if not isinstance(node, dict):
            continue
        raw_matches = node.get("cpeMatch", [])
        if isinstance(raw_matches, list):
            for match in raw_matches:
                if isinstance(match, dict) and isinstance(match.get("criteria"), str):
                    matches.append(
                        CPEMatch(
                            criteria=match["criteria"],
                            vulnerable=match.get("vulnerable") is True,
                            version_start_including=_optional_string(
                                match.get("versionStartIncluding")
                            ),
                            version_start_excluding=_optional_string(
                                match.get("versionStartExcluding")
                            ),
                            version_end_including=_optional_string(
                                match.get("versionEndIncluding")
                            ),
                            version_end_excluding=_optional_string(
                                match.get("versionEndExcluding")
                            ),
                        )
                    )
        _collect_matches(node.get("children", []), matches)


def _cvss(metrics: object) -> float | None:
    if not isinstance(metrics, dict):
        return None
    for name in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(name)
        if isinstance(entries, list) and entries and isinstance(entries[0], dict):
            data = entries[0].get("cvssData")
            if isinstance(data, dict) and isinstance(data.get("baseScore"), int | float):
                return float(data["baseScore"])
    return None


def _optional_string(value: object) -> str | None:
    return value if isinstance(value, str) else None
