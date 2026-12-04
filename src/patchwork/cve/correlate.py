from packaging.version import InvalidVersion, Version

from patchwork.models import CVE, Component, Confidence, CPEMatch, CVEFinding, Severity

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


def component_cpe(component: Component, *, version: str | None = None) -> str | None:
    names = _CPE_NAMES.get(component.name)
    if names is None:
        return None
    vendor, product = names
    return f"cpe:2.3:a:{vendor}:{product}:{version or '*'}:*:*:*:*:*:*:*"


def vulnerability_matches(component: Component, cve: CVE) -> bool:
    if component.version is None:
        return False
    expected_cpe = component_cpe(component)
    if expected_cpe is None:
        return False
    expected_parts = expected_cpe.split(":")
    return any(
        _match_applies(match.criteria, expected_parts)
        and _version_applies(component.version, match)
        for match in cve.matches
        if match.vulnerable
    )


def correlate(
    component: Component,
    vulnerabilities: tuple[CVE, ...],
    *,
    kev: frozenset[str],
    epss: dict[str, float],
) -> tuple[CVEFinding, ...]:
    findings: list[CVEFinding] = []
    for cve in vulnerabilities:
        if not vulnerability_matches(component, cve):
            continue
        score = epss.get(cve.id)
        exploited = cve.id in kev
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
                confidence=Confidence.PROBABLE,
            )
        )
    return tuple(sorted(findings, key=lambda finding: (-finding.priority, finding.cve_id)))


def _match_applies(criteria: str, expected_parts: list[str]) -> bool:
    parts = criteria.split(":")
    if len(parts) != 13:
        return False
    return parts[2:5] == expected_parts[2:5]


def _version_applies(version: str, match: CPEMatch) -> bool:
    parts = match.criteria.split(":")
    exact_version = parts[5]
    if exact_version not in {"*", "-"} and exact_version != version:
        return False
    try:
        candidate = Version(version)
    except InvalidVersion:
        return exact_version == version
    try:
        if match.version_start_including and candidate < Version(match.version_start_including):
            return False
        if match.version_start_excluding and candidate <= Version(match.version_start_excluding):
            return False
        if match.version_end_including and candidate > Version(match.version_end_including):
            return False
        if match.version_end_excluding and candidate >= Version(match.version_end_excluding):
            return False
    except InvalidVersion:
        return False
    return True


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
