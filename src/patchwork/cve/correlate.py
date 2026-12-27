import re
from enum import Enum

from packaging.version import Version

from patchwork.models import (
    CVE,
    Component,
    Confidence,
    ConfigurationNode,
    CPEMatch,
    CVEFinding,
    Severity,
)

_CPE_NAMES = {
    "nginx": ("f5", "nginx"),
    "apache": ("apache", "http_server"),
    "php": ("php", "php"),
    "python": ("python", "python"),
    "express": ("expressjs", "express"),
    "wordpress": ("wordpress", "wordpress"),
    "drupal": ("drupal", "drupal"),
    "jquery": ("jquery", "jquery"),
}
# A release has three numbers, but two are enough for WordPress 5.4, jQuery 1.7 and Drupal 7.57.
_TWO_NUMBERS = frozenset({"wordpress", "jquery"})
_OLD_DRUPAL = re.compile(r"[0-7](?![0-9])")


def mapped_components() -> frozenset[str]:
    """Noms des technologies disposant d'une table CPE (donc corrélables aux CVE)."""
    return frozenset(_CPE_NAMES)


def is_partial(name: str, version: str | None) -> bool:
    """Whether a version only names a branch, such as "Apache/2.4" or "Drupal 10".

    It can be any release of this branch: nothing says which CVEs concern it, or which remediation.
    Only the technologies that have a CPE table are concerned.
    """
    if version is None or name not in _CPE_NAMES:
        return False
    two_numbers = name in _TWO_NUMBERS or (name == "drupal" and _OLD_DRUPAL.match(version))
    return version.count(".") < (1 if two_numbers else 2)


def component_cpe(component: Component, *, version: str | None = None) -> str | None:
    names = _CPE_NAMES.get(component.name)
    if names is None:
        return None
    vendor, product = names
    return f"cpe:2.3:a:{vendor}:{product}:{version or '*'}:*:*:*:*:*:*:*"


_NEUTRAL_FIELD_VALUES = frozenset({"*", "-"})
_SW_EDITION_INDEX = 9
_ACCEPTED_FIELD_VALUES = {_SW_EDITION_INDEX: _NEUTRAL_FIELD_VALUES | {"open_source"}}


class _Verdict(Enum):
    MATCH = "match"
    NO_MATCH = "no_match"
    UNKNOWN = "unknown"


def vulnerability_matches(component: Component, cve: CVE) -> bool:
    """Indique si la version détectée est affectée, de façon volontairement conservatrice.

    Seule une configuration entièrement évaluable à partir du composant observé peut
    conclure. Tout ce qui dépend d'un autre produit, d'une plateforme, d'une négation ou
    d'un champ CPE non géré reste « inconnu » et ne produit jamais de correspondance.
    """
    if component.version is None or is_partial(component.name, component.version):
        return False
    expected_cpe = component_cpe(component)
    if expected_cpe is None:
        return False
    expected_parts = expected_cpe.split(":")
    return any(
        _evaluate(node, component.version, expected_parts) is _Verdict.MATCH
        for node in cve.configurations
    )


def _evaluate(node: ConfigurationNode, version: str, expected_parts: list[str]) -> _Verdict:
    if node.negate:
        return _Verdict.UNKNOWN
    verdicts = [_match_verdict(match, version, expected_parts) for match in node.matches]
    verdicts.extend(_evaluate(child, version, expected_parts) for child in node.children)
    if not verdicts:
        return _Verdict.UNKNOWN
    if node.operator == "OR":
        if _Verdict.MATCH in verdicts:
            return _Verdict.MATCH
        return _Verdict.UNKNOWN if _Verdict.UNKNOWN in verdicts else _Verdict.NO_MATCH
    if node.operator == "AND":
        if _Verdict.NO_MATCH in verdicts:
            return _Verdict.NO_MATCH
        return _Verdict.UNKNOWN if _Verdict.UNKNOWN in verdicts else _Verdict.MATCH
    return _Verdict.UNKNOWN


def correlate(
    component: Component,
    vulnerabilities: tuple[CVE, ...],
    *,
    kev: frozenset[str] | None,
    epss: dict[str, float],
) -> tuple[CVEFinding, ...]:
    findings: list[CVEFinding] = []
    confidence = finding_confidence(component.confidence)
    for cve in vulnerabilities:
        if not vulnerability_matches(component, cve):
            continue
        score = epss.get(cve.id)
        exploited = None if kev is None else cve.id in kev
        priority = (10_000 if exploited else 0) + round((score or 0) * 1_000)
        priority += round((cve.cvss or 0) * 10)
        findings.append(
            CVEFinding(
                cve_id=cve.id,
                description=cve.description,
                component=component,
                severity=_severity(cve.cvss),
                priority=priority,
                cvss=cve.cvss,
                kev=exploited,
                epss=score,
                confidence=confidence,
            )
        )
    return tuple(sorted(findings, key=lambda finding: (-finding.priority, finding.cve_id)))


_CONFIDENCE_RANK = {Confidence.POSSIBLE: 0, Confidence.PROBABLE: 1, Confidence.CONFIRMED: 2}


def finding_confidence(component_confidence: Confidence) -> Confidence:
    """Confiance d'une CVE : celle du composant, plafonnée à « probable ».

    Une correspondance par version ne prouve jamais l'exploitabilité (correctifs rétroportés,
    configuration) : elle ne peut donc pas être « confirmed », ni plus fiable que la détection.
    """
    return min(component_confidence, Confidence.PROBABLE, key=_CONFIDENCE_RANK.__getitem__)


def _match_verdict(match: CPEMatch, version: str, expected_parts: list[str]) -> _Verdict:
    parts = match.criteria.split(":")
    if len(parts) != 13 or parts[:2] != ["cpe", "2.3"]:
        return _Verdict.UNKNOWN
    # Autre produit ou plateforme (« running on ») : on ne sait pas l'évaluer.
    if not match.vulnerable or parts[2:5] != expected_parts[2:5]:
        return _Verdict.UNKNOWN
    # Édition, langue, plateforme logicielle ou matérielle : champ non géré, sauf l'édition
    # logicielle « open_source » (NVD l'utilise pour nginx), que les produits détectés par
    # leur en-tête public ne permettent pas de distinguer d'une édition commerciale.
    for index, part in enumerate(parts[7:], start=7):
        if part not in _ACCEPTED_FIELD_VALUES.get(index, _NEUTRAL_FIELD_VALUES):
            return _Verdict.UNKNOWN
    return _Verdict.MATCH if _version_applies(version, match, parts) else _Verdict.NO_MATCH


def _version_applies(version: str, match: CPEMatch, parts: list[str]) -> bool:
    exact_version, update = parts[5], parts[6]
    if exact_version == "-":
        # « - » signifie « sans objet » : ce n'est pas « toutes les versions ».
        return False
    if exact_version != "*":
        return _exact_version_applies(version, exact_version, update)
    if update != "*":
        return False
    # InvalidVersion is a ValueError, and int() raises another one above 4300 digits.
    try:
        candidate = Version(version)
    except ValueError:
        return False
    try:
        if match.version_start_including and candidate < Version(match.version_start_including):
            return False
        if match.version_start_excluding and candidate <= Version(match.version_start_excluding):
            return False
        if match.version_end_including and candidate > Version(match.version_end_including):
            return False
        if match.version_end_excluding and candidate >= Version(match.version_end_excluding):
            return False
    except ValueError:
        return False
    return True


def _exact_version_applies(version: str, exact_version: str, update: str) -> bool:
    # Une version détectée « 8.1.0 » est stable : elle ne correspond ni à « 8.1.0:rc1 » ni
    # à une autre mise à jour (beta, sp1...). Seule « 8.1.0:- » ou « 8.1.0:* » la couvre.
    if update in {"*", "-"}:
        return _same_version(version, exact_version)
    return _same_version(version, f"{exact_version}{update}")


def _same_version(left: str, right: str) -> bool:
    try:
        return Version(left) == Version(right)
    except ValueError:
        return left == right


def _severity(cvss: float | None) -> Severity:
    if cvss is None or cvss == 0:
        return Severity.INFO
    if cvss < 4:
        return Severity.LOW
    if cvss < 7:
        return Severity.MEDIUM
    if cvss < 9:
        return Severity.HIGH
    return Severity.CRITICAL
