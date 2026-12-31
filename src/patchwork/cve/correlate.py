import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum, StrEnum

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

#: The vendor and the product that the NVD gives to each technology. nginx has two products.
_CPE_NAMES: dict[str, tuple[tuple[str, str], ...]] = {
    "nginx": (("f5", "nginx"), ("f5", "nginx_open_source")),
    "apache": (("apache", "http_server"),),
    "php": (("php", "php"),),
    "python": (("python", "python"),),
    "express": (("openjsf", "express"),),
    "wordpress": (("wordpress", "wordpress"),),
    "drupal": (("drupal", "drupal"),),
    "jquery": (("jquery", "jquery"),),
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


class NotCompared(StrEnum):
    """Why the CVEs of a component are never searched. The value is the text to show."""

    TECHNOLOGY = "technology that Patchwork does not compare"
    UNKNOWN_VERSION = "unknown version"
    PARTIAL_VERSION = "partial version"


def not_compared(name: str, version: str | None) -> NotCompared | None:
    """The reason to leave a component out of the comparison, or ``None`` if it can be compared.

    It only depends on what was detected. A component that can be compared may still have no answer
    from the NVD: this is another reason, which makes the results partial.
    """
    if name not in _CPE_NAMES:
        return NotCompared.TECHNOLOGY
    if version is None:
        return NotCompared.UNKNOWN_VERSION
    return NotCompared.PARTIAL_VERSION if is_partial(name, version) else None


def component_cpes(component: Component, *, version: str | None = None) -> tuple[str, ...]:
    """The names to ask the NVD about: one for each product, none without a CPE table."""
    return tuple(
        f"cpe:2.3:a:{vendor}:{product}:{version or '*'}:*:*:*:*:*:*:*"
        for vendor, product in _CPE_NAMES.get(component.name, ())
    )


_NEUTRAL_FIELD_VALUES = frozenset({"*", "-"})
_SW_EDITION_INDEX = 9
_TARGET_SW_INDEX = 10
_ACCEPTED_FIELD_VALUES = {
    _SW_EDITION_INDEX: _NEUTRAL_FIELD_VALUES | {"open_source"},
    _TARGET_SW_INDEX: _NEUTRAL_FIELD_VALUES | {"node.js"},
}
_NOT_IN_A_NAME = re.compile(r"[^A-Za-z0-9./+-]+")
_MAX_SYSTEM_LENGTH = 64


class _Verdict(Enum):
    """What a part of a configuration says. With an "OR", the first one of this list wins."""

    MATCH = "match"
    POSSIBLE = "possible"  # the component, with something that a scan cannot check
    UNKNOWN = "unknown"
    SYSTEM = "system"  # an operating system alone: it says nothing about the component
    NO_MATCH = "no_match"


@dataclass(frozen=True, slots=True)
class _Result:
    verdict: _Verdict
    systems: frozenset[str] = frozenset()  # the operating systems that the NVD also requires
    versions_given: bool = True  # false if the NVD does not say which versions are affected


_UNKNOWN = _Result(_Verdict.UNKNOWN)
_NO_MATCH = _Result(_Verdict.NO_MATCH)
_MATCH = _Result(_Verdict.MATCH)


def vulnerability_matches(component: Component, cve: CVE) -> bool:
    """Indique si la version détectée est affectée, de façon volontairement conservatrice.

    Seule une configuration entièrement évaluable à partir du composant observé peut
    conclure. Tout ce qui dépend d'un autre produit, d'une plateforme, d'une négation ou
    d'un champ CPE non géré reste « inconnu » et ne produit jamais de correspondance.
    """
    return _applies(component, cve).verdict is _Verdict.MATCH


_SYSTEMS_REASON = "NVD limits this CVE to "
_VERSIONS_REASON = "NVD does not say which versions of "


def is_reason_to_verify(text: str) -> bool:
    """Recognizes the reasons below: each one speaks of a single CVE."""
    return text.startswith((_SYSTEMS_REASON, _VERSIONS_REASON))


def reasons_to_verify(component: Component, cve: CVE) -> tuple[str, ...]:
    """Why a CVE that does not surely concern a component still can. Empty if nothing says so.

    There are two reasons only: the NVD also requires an operating system, or it gives no version.
    A CVE that depends on a module or on another product has no reason: it is left out.
    """
    result = _applies(component, cve)
    if result.verdict is not _Verdict.POSSIBLE:
        return ()
    reasons = []
    if result.systems:
        kind = "an operating system" if len(result.systems) == 1 else "operating systems"
        names = ", ".join(sorted(result.systems))
        reasons.append(f"{_SYSTEMS_REASON}{kind} that Patchwork does not detect: {names}")
    if not result.versions_given:
        reasons.append(f"{_VERSIONS_REASON}{component.name} this CVE affects")
    return tuple(reasons)


def _applies(component: Component, cve: CVE) -> _Result:
    if component.version is None or is_partial(component.name, component.version):
        return _UNKNOWN
    products = _CPE_NAMES.get(component.name, ())
    # One configuration is enough: if one of them is sure, the CVE is sure.
    return _either([_evaluate(node, component.version, products) for node in cve.configurations])


def _evaluate(
    node: ConfigurationNode, version: str, products: tuple[tuple[str, str], ...]
) -> _Result:
    if node.negate:
        return _UNKNOWN
    results = [_match_result(match, version, products) for match in node.matches]
    results.extend(_evaluate(child, version, products) for child in node.children)
    if node.operator == "OR":
        return _either(results)
    return _together(results) if node.operator == "AND" else _UNKNOWN


def _either(results: Sequence[_Result]) -> _Result:
    """An "OR": the best verdict wins."""
    for verdict in _Verdict:
        same = [result for result in results if result.verdict is verdict]
        if same:
            # The CVE is only limited to some systems if each of these results requires one.
            systems = _systems(same) if all(result.systems for result in same) else frozenset()
            return _Result(verdict, systems, all(result.versions_given for result in same))
    return _UNKNOWN


def _together(results: Sequence[_Result]) -> _Result:
    """An "AND": each part is required. The component with a system is only possible."""
    verdicts = {result.verdict for result in results}
    if _Verdict.NO_MATCH in verdicts:
        return _NO_MATCH
    if not verdicts or _Verdict.UNKNOWN in verdicts:
        return _UNKNOWN
    verdict = verdicts.pop() if len(verdicts) == 1 else _Verdict.POSSIBLE
    return _Result(verdict, _systems(results), all(result.versions_given for result in results))


def _systems(results: Sequence[_Result]) -> frozenset[str]:
    return frozenset(name for result in results for name in result.systems)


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
        reasons: tuple[str, ...] = ()
        if not vulnerability_matches(component, cve):
            reasons = reasons_to_verify(component, cve)
            if not reasons:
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
                confidence=Confidence.POSSIBLE if reasons else confidence,
                to_verify=reasons,
            )
        )
    return tuple(sorted(findings, key=finding_order))


def finding_order(finding: CVEFinding) -> tuple[bool, int, str]:
    """A CVE to be verified comes after all the others, whatever its priority."""
    return finding.confidence is Confidence.POSSIBLE, -finding.priority, finding.cve_id


_CONFIDENCE_RANK = {Confidence.POSSIBLE: 0, Confidence.PROBABLE: 1, Confidence.CONFIRMED: 2}


def finding_confidence(component_confidence: Confidence) -> Confidence:
    """Confiance d'une CVE : celle du composant, plafonnée à « probable ».

    Une correspondance par version ne prouve jamais l'exploitabilité (correctifs rétroportés,
    configuration) : elle ne peut donc pas être « confirmed », ni plus fiable que la détection.
    """
    return min(component_confidence, Confidence.PROBABLE, key=_CONFIDENCE_RANK.__getitem__)


def _match_result(match: CPEMatch, version: str, products: tuple[tuple[str, str], ...]) -> _Result:
    parts = match.criteria.split(":")
    if len(parts) != 13 or parts[:2] != ["cpe", "2.3"]:
        return _UNKNOWN
    if parts[2] == "o" and not match.vulnerable:
        name = _NOT_IN_A_NAME.sub(" ", parts[4].replace("\\", ""))[:_MAX_SYSTEM_LENGTH].strip()
        return _Result(_Verdict.SYSTEM, frozenset({name})) if name else _UNKNOWN
    # Autre produit ou plateforme (« running on ») : on ne sait pas l'évaluer.
    if not match.vulnerable or parts[2] != "a" or (parts[3], parts[4]) not in products:
        return _UNKNOWN
    # Édition, langue, plateforme logicielle ou matérielle : champ non géré, sauf l'édition
    # logicielle « open_source » (NVD l'utilise pour nginx), que les produits détectés par
    # leur en-tête public ne permettent pas de distinguer d'une édition commerciale, et la
    # plateforme « node.js », celle d'Express.
    for index, part in enumerate(parts[7:], start=7):
        if part not in _ACCEPTED_FIELD_VALUES.get(index, _NEUTRAL_FIELD_VALUES):
            return _UNKNOWN
    return _version_result(version, match, parts)


def _version_result(version: str, match: CPEMatch, parts: list[str]) -> _Result:
    exact_version, update = parts[5], parts[6]
    if exact_version == "-":
        # « - » signifie « sans objet » : ce n'est pas « toutes les versions ».
        return _NO_MATCH
    if exact_version != "*":
        return _MATCH if _exact_version_applies(version, exact_version, update) else _NO_MATCH
    if update != "*":
        return _NO_MATCH
    # InvalidVersion is a ValueError, and int() raises another one above 4300 digits.
    try:
        in_range = _is_in_range(Version(version), match)
    except ValueError:
        return _NO_MATCH
    if in_range is None:
        return _Result(_Verdict.POSSIBLE, versions_given=False)
    return _MATCH if in_range else _NO_MATCH


def _is_in_range(candidate: Version, match: CPEMatch) -> bool | None:
    """Whether a version is between the limits of the NVD. ``None`` if it gives no limit."""
    start, after = match.version_start_including, match.version_start_excluding
    end, before = match.version_end_including, match.version_end_excluding
    if not (start or after or end or before):
        return None
    return not (
        (start and candidate < Version(start))
        or (after and candidate <= Version(after))
        or (end and candidate > Version(end))
        or (before and candidate >= Version(before))
    )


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
