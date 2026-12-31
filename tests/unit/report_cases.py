"""Scénarios de rapport partagés par les tests et la génération des fichiers de référence."""

from dataclasses import replace
from datetime import UTC, date, datetime

from patchwork.config import ScanLimits
from patchwork.cve.service import CVEAssessment
from patchwork.models import (
    Component,
    Confidence,
    CVEFinding,
    Evidence,
    HttpObservation,
    ReconObservation,
    Severity,
)
from patchwork.recon.crawler import CrawlError, CrawlResult
from patchwork.remediation.engine import RemediationEngine
from patchwork.remediation.schema import KnowledgeDocument
from tests.unit.kb_helpers import component_entry, config_entry, cve_entry

NOW = datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)
STALE_EPOCH = datetime(2026, 12, 2, 12, 0, 0, tzinfo=UTC).timestamp()


def clock() -> datetime:
    return NOW


def engine() -> RemediationEngine:
    entries = [
        cve_entry(
            id="CVE-2026-0001",
            fixed_in=[{"component": "nginx", "version": "1.20.1"}],
            summary="Entrée fictive de CVE.",
        ),
        component_entry(
            id="nginx-lt-1-20-1",
            component="nginx",
            affected={"version_end_excluding": "1.20.1"},
            fixed_in="1.20.1",
            cves=["CVE-2026-0001"],
            backport_risk=True,
            summary="Règle fictive nginx liée à CVE-2026-0001.",
        ),
        config_entry(
            id="EXP-GIT-HEAD",
            title="Entrée fictive : dépôt Git exposé",
            severity="info",
            summary="Entrée fictive de configuration pour la sonde git-head.",
            steps=["Correction : retirer le dossier .git.", "Vérification : redemander la page."],
            snippets=[{"platform": "nginx", "code": "location ~ /dot-git { deny all; }"}],
        ),
        config_entry(
            id="EXP-DIR-LISTING",
            title="Entrée fictive : listing de répertoire",
            severity="info",
            summary="Entrée fictive de configuration pour la sonde directory-listing.",
            steps=["Correction : désactiver le listing."],
        ),
        component_entry(
            id="jquery-lt-3-5-0",
            component="jquery",
            affected={"version_start_including": "1.0.3", "version_end_excluding": "3.5.0"},
            fixed_in="3.5.0",
            cves=["CVE-2026-0002"],
            backport_risk=False,
            summary="Règle fictive jQuery liée à CVE-2026-0002.",
        ),
        component_entry(
            id="apache-lt-2-4-60",
            component="apache",
            affected={"version_start_including": "2.4.0", "version_end_excluding": "2.4.60"},
            fixed_in="2.4.60",
            cves=[f"CVE-2026-100{number}" for number in range(1, 7)],
            backport_risk=True,
            summary="Fictional rule of Apache.",
        ),
    ]
    return RemediationEngine(
        [KnowledgeDocument.model_validate(entry).root for entry in entries],
        clock=lambda: date(2026, 12, 5),
    )


def observation(url: str) -> ReconObservation:
    return ReconObservation(HttpObservation(url, 200, (), b"", (), None), ())


def component(
    name: str,
    version: str | None,
    confidence: Confidence = Confidence.PROBABLE,
    evidence: tuple[Evidence, ...] = (),
) -> Component:
    return Component(name, version, evidence, confidence)


def finding(
    cve_id: str,
    target: Component,
    *,
    priority: int,
    cvss: float | None,
    severity: Severity,
    kev: bool | None,
    epss: float | None,
    confidence: Confidence | None = None,
) -> CVEFinding:
    return CVEFinding(
        cve_id=cve_id,
        description=f"Description fictive de {cve_id}.",
        component=target,
        severity=severity,
        priority=priority,
        cvss=cvss,
        kev=kev,
        epss=epss,
        confidence=confidence or target.confidence,
    )


NGINX = component(
    "nginx",
    "1.18.0",
    evidence=(
        Evidence("https://lab.example/", "header:server", "nginx/1.18.0"),
        Evidence("https://lab.example/?utm=1&token=SECRET", "header:server", "nginx/1.18.0"),
    ),
)
JQUERY = component(
    "jquery",
    "3.4.1",
    evidence=(
        Evidence(
            "https://lab.example/page?session=abc123",
            "html:asset-url",
            "https://cdn.example/jquery-3.4.1.min.js?key=abc123&v=1#frag",
        ),
    ),
)
PHP = component(
    "php",
    None,
    Confidence.POSSIBLE,
    (Evidence("https://lab.example/", "cookie:name", "PHPSESSID"),),
)
WORDPRESS = component(
    "wordpress",
    "5.8",
    Confidence.POSSIBLE,
    (Evidence("https://lab.example/", "html:asset-path", "/wp-content/"),),
)
CUSTOM = component(
    "hugo",
    "0.120.0",
    evidence=(
        Evidence("https://lab.example/", "header:x-generator", "Z" * 40 + " " + "a1b2" * 12),
    ),
)

LIMITS = ScanLimits()


def minimal() -> dict:
    return {
        "target": "https://lab.example/",
        "limits": LIMITS,
        "allow_private": False,
        "crawl": CrawlResult((observation("https://lab.example/"),)),
        "components": [NGINX],
        "assessment": None,
    }


def full() -> dict:
    findings = (
        finding(
            "CVE-2026-0001", NGINX, priority=11_098, cvss=9.8, severity=Severity.CRITICAL,
            kev=True, epss=0.9,
        ),
        finding(
            "CVE-2026-0002", JQUERY, priority=575, cvss=7.5, severity=Severity.HIGH,
            kev=False, epss=0.5,
        ),
        finding(
            "CVE-2099-0001", JQUERY, priority=0, cvss=None, severity=Severity.INFO,
            kev=False, epss=None,
        ),
        finding(
            "CVE-2026-0003", WORDPRESS, priority=40, cvss=4.0, severity=Severity.MEDIUM,
            kev=False, epss=0.01, confidence=Confidence.POSSIBLE,
        ),
    )  # fmt: skip
    return {
        "target": "https://user:pw@lab.example/app?token=SECRET#top",
        "limits": ScanLimits(max_pages=10, max_depth=1),
        "allow_private": True,
        "crawl": CrawlResult(
            (observation("https://lab.example/"), observation("https://lab.example/a")),
            (
                CrawlError(
                    "https://lab.example/redir?session=abc123",
                    "La redirection vers une autre origine est interdite.",
                ),
            ),
        ),
        "components": [WORDPRESS, JQUERY, PHP, CUSTOM, NGINX],
        "assessment": CVEAssessment(
            findings=findings,
            assessed=(NGINX, JQUERY, WORDPRESS),
            stale_sources={"nvd": STALE_EPOCH},
        ),
    }


def degraded() -> dict:
    findings = (
        finding(
            "CVE-2026-0001", NGINX, priority=98, cvss=9.8, severity=Severity.CRITICAL,
            kev=None, epss=None,
        ),
    )  # fmt: skip
    return {
        "target": "http://127.0.0.1:8080",
        "limits": LIMITS,
        "allow_private": True,
        "crawl": CrawlResult(
            (observation("http://127.0.0.1:8080/"),),
            (
                CrawlError(
                    "http://127.0.0.1:8080/b?key=zzz",
                    "ReadError : https://x.example/y?token=abc réinitialisée",
                    fatal=True,
                ),
            ),
        ),
        "components": [WORDPRESS, NGINX],
        "assessment": CVEAssessment(
            findings=findings,
            assessed=(NGINX,),
            unassessed=(WORDPRESS,),
            kev_available=False,
            epss_available=False,
        ),
    }


HOSTILE_IN_A_LIST = (
    "<b>x</b> </li></ul><h2>Title</h2> [a](javascript:alert(1)) [CVE-2026-1001] | a | b |\n"
    "|---|---|\n| c | d |\n# Title\n- [CVE-2026-9999](https://evil.example/)\n\n### Card\n1. one"
)


def grouped() -> dict:
    """Several CVEs with the same fix, and all the reasons to keep some of them apart."""
    apache, newer = component("apache", "2.4.38"), component("apache", "2.4.39")
    php = component("php", "7.2.10")
    systems = "NVD limits this CVE to an operating system that Patchwork does not detect: windows"
    versions = "NVD does not say which versions of apache this CVE affects"
    probable, possible = Confidence.PROBABLE, Confidence.POSSIBLE
    rows: list[tuple[str, Component, int, float | None, bool, Confidence, tuple[str, ...]]] = [
        ("CVE-2026-1002", apache, 10_900, 9.8, True, probable, ()),
        ("CVE-2026-2002", php, 800, 8.1, False, probable, ()),
        ("CVE-2026-1001", apache, 700, 7.5, False, probable, ()),
        ("CVE-2026-1001", newer, 700, 7.5, False, probable, ()),  # another version
        ("CVE-2099-1002", apache, 600, 6.1, False, probable, ()),  # the rule does not cite it
        ("CVE-2026-2001", php, 500, 5.0, False, probable, ()),
        ("CVE-2099-1001", apache, 400, 4.0, False, probable, ()),
        ("CVE-2026-1003", apache, 0, None, False, probable, ()),
        ("CVE-2026-1004", apache, 300, 9.0, False, possible, (systems,)),
        ("CVE-2026-1006", apache, 200, 8.0, False, possible, (systems, versions)),
        ("CVE-2026-1005", apache, 100, 7.0, False, possible, (versions,)),
        ("CVE-2026-2003", php, 50, 5.0, False, possible, (systems,)),
    ]
    findings = tuple(
        replace(
            finding(
                cve_id, target, priority=priority, cvss=cvss, severity=Severity.HIGH, kev=kev,
                epss=0.1, confidence=confidence,
            ),
            to_verify=reasons,
            **({"description": HOSTILE_IN_A_LIST} if cve_id in HOSTILE_IDS else {}),
        )
        for cve_id, target, priority, cvss, kev, confidence, reasons in rows
    )  # fmt: skip
    return {
        **minimal(),
        "components": [apache, newer, php],
        "assessment": CVEAssessment(findings, assessed=(apache, newer, php)),
    }


HOSTILE_IDS = {"CVE-2026-1001", "CVE-2026-2001"}
CASES = {"minimal": minimal, "full": full, "degraded": degraded}


# --- Scénario hostile : toutes les données externes tentent d'injecter du contenu actif ---

HOSTILE_COMPONENT = "<script>alert(1)</script>"
HOSTILE_DESCRIPTION = (
    "<img src=x onerror=alert(1)> [clic](javascript:alert(1)) ![i](https://evil.example/p.png) "
    "<https://evil.example/auto> https://evil.example/bare www.evil.example"
    "\n# Faux titre\n---\n- faux item"
)


def hostile_engine() -> RemediationEngine:
    hostile_texts = {
        "title": "<b>Titre</b> [t](javascript:alert(1))",
        "summary": "<script>alert(1)</script> `x` ```` y ``` z",
        "steps": ["[lien](javascript:alert(1))", "<img src=x onerror=alert(1)>"],
        "snippets": [
            {
                "platform": "nginx",
                "code": "\n".join(
                    ["a", "```", "b", "````", "</code></pre><script>alert(1)</script>", ""]
                ),
            }
        ],
        "references": [
            "https://example.com/ok",
            'https://example.com/a"onmouseover="alert(1)',
            "https://example.com/p(a)",
        ],
    }
    entry = cve_entry(
        id="CVE-2026-0666",
        fixed_in=[{"component": "nginx", "version": "1.20.1"}],
        **hostile_texts,
    )
    exposures = [
        config_entry(id="EXP-GIT-HEAD", severity="info", **hostile_texts),
        config_entry(id="EXP-DIR-LISTING", severity="info", **hostile_texts),
    ]
    return RemediationEngine(
        [KnowledgeDocument.model_validate(item).root for item in (entry, *exposures)],
        clock=lambda: date(2026, 12, 5),
    )


def hostile() -> dict:
    target = component(
        HOSTILE_COMPONENT,
        '1.0"><img src=x onerror=alert(1)>',
        evidence=(
            Evidence(
                "https://evil<script>.example/<img src=x onerror=alert(1)>?q=1",
                "header:x-evil",
                "[clic](javascript:alert(1)) ![i](https://evil.example/p.png) <https://evil.example>",
            ),
            Evidence("https://lab.example/", "cookie:name", '"><svg onload=alert(1)>'),
            Evidence("https://lab.example/", "html:asset-url", "javascript:alert(1)"),
            Evidence(
                "https://lab.example/",
                "header:x-multi",
                "ligne\n# Faux titre\n---\n- faux item\n```` a ``` b `` c ` d",
            ),
        ),
    )
    nginx = component("nginx", "1.18.0")
    findings = (
        finding(
            "CVE-2026-0666", nginx, priority=500, cvss=8.0, severity=Severity.HIGH,
            kev=False, epss=0.1,
        ),
        CVEFinding(
            cve_id='CVE-2026-0667"><script>alert(1)</script>',
            description=HOSTILE_DESCRIPTION,
            component=target,
            severity=Severity.LOW,
            priority=1,
            cvss=1.0,
            kev=None,
            epss=None,
            confidence=Confidence.POSSIBLE,
        ),
    )  # fmt: skip
    return {
        "target": "http://evil<script>.example/?a=1",
        "limits": LIMITS,
        "allow_private": False,
        "crawl": CrawlResult(
            (observation("http://x/"),),
            (
                CrawlError(
                    "https://evil.example/<img src=x onerror=alert(1)>?k=v",
                    "<script>alert(2)</script> [x](javascript:alert(3))\n# Faux titre",
                ),
            ),
        ),
        "components": [target, nginx],
        "assessment": CVEAssessment(findings=findings, assessed=(nginx,), kev_available=False),
    }


# --- Scénarios actifs (rapport v2) ---

from datetime import timedelta  # noqa: E402

from patchwork.exposure.interpret import (  # noqa: E402
    Outcome,
    ProbeResult,
    Reason,
    Signature,
    failed,
)
from patchwork.safety.catalog import PROBE_PATHS, ProbeId  # noqa: E402
from patchwork.safety.ownership import Origin, OwnershipMethod, _grant  # noqa: E402

FINGERPRINT = "0123456789ab"


def proof(
    method: OwnershipMethod = OwnershipMethod.WELL_KNOWN, origin: str = "https://lab.example"
):
    return _grant(
        Origin.parse(origin),
        method,
        verified_at=NOW,
        expires_at=NOW + timedelta(hours=24),
        fingerprint=None if method is OwnershipMethod.LOOPBACK else FINGERPRINT,
        pinned_addresses=("93.184.216.34",),
    )


def probe_result(
    probe: ProbeId,
    outcome: Outcome,
    reason: Reason,
    *,
    status: int | None = 200,
    signature: Signature | None = None,
    confidence: Confidence | None = None,
    truncated: bool = False,
) -> ProbeResult:
    return ProbeResult(
        probe, PROBE_PATHS[probe], status, outcome, confidence, signature, reason, truncated
    )


EXPOSED_GIT = probe_result(
    ProbeId.GIT_HEAD,
    Outcome.EXPOSED,
    Reason.SIGNATURE_OBSERVED,
    signature=Signature.GIT_HEAD_REF,
    confidence=Confidence.CONFIRMED,
)
EXPOSED_LISTING = probe_result(
    ProbeId.DIRECTORY_LISTING,
    Outcome.EXPOSED,
    Reason.SIGNATURE_OBSERVED,
    signature=Signature.LISTING_NGINX,
    confidence=Confidence.CONFIRMED,
    truncated=True,
)
CLEAN_STATUS = probe_result(
    ProbeId.SERVER_STATUS,
    Outcome.NOT_EXPOSED,
    Reason.NOT_FOUND,
    status=404,
    confidence=Confidence.PROBABLE,
)
CLEAN_GIT = probe_result(
    ProbeId.GIT_HEAD,
    Outcome.NOT_EXPOSED,
    Reason.ACCESS_REFUSED,
    status=403,
    confidence=Confidence.PROBABLE,
)
CLEAN_LISTING = probe_result(
    ProbeId.DIRECTORY_LISTING,
    Outcome.NOT_EXPOSED,
    Reason.SIGNATURE_ABSENT,
    confidence=Confidence.POSSIBLE,
)


def active_verified() -> dict:
    """Preuve par fichier .well-known ; deux expositions, une sonde propre."""
    return {
        **full(),
        "target": "https://lab.example/",
        "ownership": proof(),
        "probe_results": [CLEAN_STATUS, EXPOSED_LISTING, EXPOSED_GIT],  # volontairement en désordre
    }


def active_loopback() -> dict:
    """Cible de loopback : preuve levée ; aucune exposition."""
    return {
        **minimal(),
        "target": "http://127.0.0.1:8080/",
        "allow_private": True,
        "ownership": proof(OwnershipMethod.LOOPBACK, "http://127.0.0.1:8080"),
        "probe_results": [CLEAN_GIT, CLEAN_STATUS, CLEAN_LISTING],
    }


def active_partial() -> dict:
    """Limitation de débit : la première sonde échoue, les suivantes sont arrêtées."""
    return {
        **minimal(),
        "ownership": proof(OwnershipMethod.META),
        "probe_results": [
            failed(ProbeId.GIT_HEAD),
            failed(ProbeId.SERVER_STATUS, Reason.PROBES_HALTED),
            # DIRECTORY_LISTING absente : jamais présentée comme « non exposée »
        ],
    }


def active_degraded() -> dict:
    """Budget épuisé, redirection, page tronquée, serveur en erreur et exploration interrompue."""
    degraded_case = degraded()
    return {
        **degraded_case,
        "ownership": proof(OwnershipMethod.WELL_KNOWN, "http://127.0.0.1:8080"),
        "probe_results": [
            probe_result(
                ProbeId.GIT_HEAD,
                Outcome.INCONCLUSIVE,
                Reason.REDIRECT_NOT_FOLLOWED,
                status=302,
            ),
            probe_result(ProbeId.SERVER_STATUS, Outcome.ERROR, Reason.SERVER_ERROR, status=500),
            failed(ProbeId.DIRECTORY_LISTING, Reason.BUDGET_EXHAUSTED),
        ],
    }


ACTIVE_CASES = {
    "active_verified": active_verified,
    "active_loopback": active_loopback,
    "active_partial": active_partial,
    "active_degraded": active_degraded,
}


def hostile_active() -> dict:
    """Scénario hostile avec sondes : exposures, remédiations hostiles de la base."""
    return {
        **hostile(),
        "ownership": proof(OwnershipMethod.META),
        "probe_results": [EXPOSED_GIT, EXPOSED_LISTING, CLEAN_STATUS],
    }
