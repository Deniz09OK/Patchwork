from typing import Any

import httpx

from patchwork.cve.cache import SQLiteCache
from patchwork.cve.http import PublicDataClient
from patchwork.models import CVE, ConfigurationNode, CPEMatch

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
    return CVE(
        id=raw_cve["id"],
        description=description,
        cvss=_cvss(raw_cve.get("metrics", {})),
        configurations=_parse_configurations(raw_cve.get("configurations", [])),
    )


def _parse_configurations(raw_configurations: object) -> tuple[ConfigurationNode, ...]:
    if not isinstance(raw_configurations, list):
        return ()
    configurations: list[ConfigurationNode] = []
    for configuration in raw_configurations:
        if not isinstance(configuration, dict):
            continue
        # Une configuration NVD combine ses nœuds avec son propre opérateur (OR par défaut).
        children = _parse_nodes(configuration.get("nodes", []))
        configurations.append(
            ConfigurationNode(
                operator=_operator(configuration.get("operator")),
                negate=configuration.get("negate") is True,
                children=children,
            )
        )
    return tuple(configurations)


def _parse_nodes(raw_nodes: object) -> tuple[ConfigurationNode, ...]:
    if not isinstance(raw_nodes, list):
        return ()
    return tuple(_parse_node(node) for node in raw_nodes if isinstance(node, dict))


def _parse_node(node: dict[str, Any]) -> ConfigurationNode:
    return ConfigurationNode(
        operator=_operator(node.get("operator")),
        negate=node.get("negate") is True,
        matches=_parse_matches(node.get("cpeMatch", [])),
        children=_parse_nodes(node.get("children", [])),
    )


def _operator(value: object) -> str:
    return value.upper() if isinstance(value, str) else "OR"


def _parse_matches(raw_matches: object) -> tuple[CPEMatch, ...]:
    if not isinstance(raw_matches, list):
        return ()
    return tuple(
        CPEMatch(
            criteria=match["criteria"],
            vulnerable=match.get("vulnerable") is True,
            version_start_including=_optional_string(match.get("versionStartIncluding")),
            version_start_excluding=_optional_string(match.get("versionStartExcluding")),
            version_end_including=_optional_string(match.get("versionEndIncluding")),
            version_end_excluding=_optional_string(match.get("versionEndExcluding")),
        )
        for match in raw_matches
        if isinstance(match, dict) and isinstance(match.get("criteria"), str)
    )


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
