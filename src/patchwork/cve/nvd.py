import re
from collections.abc import Callable
from typing import Any

import httpx

from patchwork.cve.cache import SQLiteCache
from patchwork.cve.errors import IncompleteDataError
from patchwork.cve.http import PublicDataClient
from patchwork.models import CVE, ConfigurationNode, CPEMatch

# Limites publiées par NVD : 5 requêtes / 30 s sans clé API, 50 requêtes / 30 s avec clé.
INTERVAL_WITHOUT_API_KEY_SECONDS = 6.0
INTERVAL_WITH_API_KEY_SECONDS = 0.6

# Nombre maximal de pages demandées pour un même CPE. NVD renvoie au plus 2000 CVE par page :
# 10 pages couvrent 20 000 CVE, très au-delà des produits corrélés (le plus chargé mesuré en
# compte 286), et bornent un nom de produit à 10 requêtes (une minute sans clé API). Au-delà, le
# résultat est déclaré incomplet : le composant reste « non évalué », jamais évalué sur une liste
# tronquée.
MAX_PAGES = 10

CVES_PATH = "/rest/json/cves/2.0"

# The preferred versions of CVSS first. A score of version 2 is only used if there is no other one.
_CVSS_METRICS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")

# "CVE-2021-23017" has 14 characters. The identifiers are sent to FIRST EPSS and written in reports.
MAX_ID_LENGTH = 64
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


class NVDClient(PublicDataClient):
    origin = "https://services.nvd.nist.gov"
    source = "nvd"
    # Réponse typique : de 0,2 à 2,1 Mo (mesuré le 2026-12-17 sur huit produits corrélés ; PHP 5.6.0
    # = 2 061 870 octets pour 225 CVE ; 5 à 29 Ko par CVE). 16 Mio laissent une marge d'un
    # facteur 8 et tiennent plus de 1500 CVE par page.
    max_response_bytes = 16 * 1024 * 1024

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
        """Toutes les CVE du CPE, page après page (``startIndex``), ou une erreur explicite.

        Chaque page passe par le cache (clé propre à la page) et par l'espacement des requêtes.
        Une pagination incohérente, ou qui dépasse ``MAX_PAGES``, lève ``IncompleteDataError`` :
        on ne renvoie jamais une liste partielle comme si elle était complète.
        """
        collected: list[CVE] = []
        total = 0
        start = 0
        for page in range(1, MAX_PAGES + 1):
            params = {"cpeName": cpe_name}
            if start:
                params["startIndex"] = str(start)
            payload = await self._get_object(CVES_PATH, params, check=_page_check(start))
            cves, received, page_total = _read_page(payload, start)
            if page > 1 and page_total != total:
                raise _incomplete(
                    f"totalResults changed during pagination ({total} then {page_total})"
                )
            total = page_total
            collected.extend(cves)
            start += received
            if start == total:
                return tuple(collected)
        raise _incomplete(f"limit of {MAX_PAGES} pages reached with {start} results out of {total}")


def _incomplete(reason: str) -> IncompleteDataError:
    return IncompleteDataError(
        f"{NVDClient.source}: incomplete result ({reason}).", source=NVDClient.source
    )


def _page_check(start: int) -> Callable[[dict[str, Any]], None]:
    """Validation d'une page avant sa mise en cache : une page incohérente n'est pas conservée."""

    def check(payload: dict[str, Any]) -> None:
        _read_page(payload, start)

    return check


def _read_page(payload: dict[str, Any], start: int) -> tuple[list[CVE], int, int]:
    """CVE d'une page NVD, nombre de résultats reçus et ``totalResults``, après contrôle de la page.

    L'enveloppe (``totalResults``, ``startIndex``, ``resultsPerPage``) doit être complète et
    cohérente avec la page demandée et son contenu ; sinon on ne peut pas affirmer qu'il ne
    manque rien. Une page dont une CVE est illisible est refusée pour la même raison.
    """
    items = payload.get("vulnerabilities")
    if not isinstance(items, list):
        raise _incomplete("vulnerabilities list missing")
    total = _count(payload, "totalResults")
    announced_start = _count(payload, "startIndex")
    per_page = _count(payload, "resultsPerPage")
    if announced_start != start:
        raise _incomplete(f"startIndex {announced_start} returned for {start} requested")
    if per_page != len(items):
        raise _incomplete(f"resultsPerPage {per_page} for {len(items)} results received")
    if start + len(items) > total:
        raise _incomplete(f"{start + len(items)} results received for totalResults {total}")
    if not items and start < total:
        raise _incomplete(f"empty page at startIndex {start} while {total - start} are missing")
    try:
        cves = [
            parsed
            for item in items
            if isinstance(item, dict) and (parsed := _parse_cve(item)) is not None
        ]
    except RecursionError:
        raise _incomplete("a configuration is nested too deeply") from None
    return cves, len(items), total


def _count(payload: dict[str, Any], name: str) -> int:
    value = payload.get(name)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise _incomplete(f"field {name} missing or invalid")
    return value


def _parse_cve(item: dict[str, Any]) -> CVE | None:
    raw_cve = item.get("cve")
    if not isinstance(raw_cve, dict) or not isinstance(raw_cve.get("id"), str):
        return None
    cve_id: str = raw_cve["id"]
    if not cve_id.isascii() or len(cve_id) > MAX_ID_LENGTH:
        raise _incomplete("a CVE has an unreadable identifier")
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
        id=cve_id,
        # JSON can escape one half of a character ("\ud800"), which no file can hold.
        description=_LONE_SURROGATE.sub("\ufffd", description),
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
    """The base score, in the first version of CVSS that has one.

    The NVD can give several scores for one version: the one that it marks as primary is kept, else
    the highest.
    """
    if not isinstance(metrics, dict):
        return None
    for name in _CVSS_METRICS:
        entries = metrics.get(name)
        scores = [
            (entry.get("type") == "Primary", score)
            for entry in (entries if isinstance(entries, list) else [])
            if isinstance(entry, dict)
            and isinstance(data := entry.get("cvssData"), dict)
            and (score := _score(data.get("baseScore"))) is not None
        ]
        if scores:
            return max(scores)[1]
    return None


def _score(value: object) -> float | None:
    """A CVSS score: a number from 0 to 10, otherwise None (the value is ignored).

    The comparison also rules out NaN, infinity and the integers that are too large for a float.
    """
    if isinstance(value, bool) or not isinstance(value, int | float) or not 0 <= value <= 10:
        return None
    return float(value)


def _optional_string(value: object) -> str | None:
    return value if isinstance(value, str) else None
