"""Scénarios de rapport partagés par les tests et la génération des fichiers de référence."""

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
from tests.unit.kb_helpers import component_entry, cve_entry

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
            backport_risk=True,
            summary="Règle fictive nginx liée à CVE-2026-0001.",
        ),
        component_entry(
            id="jquery-lt-3-5-0",
            component="jquery",
            affected={"version_start_including": "1.0.3", "version_end_excluding": "3.5.0"},
            fixed_in="3.5.0",
            backport_risk=False,
            summary="Règle fictive jQuery liée à CVE-2026-0002.",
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


CASES = {"minimal": minimal, "full": full, "degraded": degraded}


# --- Scénario hostile : toutes les données externes tentent d'injecter du contenu actif ----------

HOSTILE_COMPONENT = "<script>alert(1)</script>"
HOSTILE_DESCRIPTION = (
    "<img src=x onerror=alert(1)> [clic](javascript:alert(1)) ![i](https://evil.example/p.png) "
    "<https://evil.example/auto> https://evil.example/bare www.evil.example"
    "\n# Faux titre\n---\n- faux item"
)


def hostile_engine() -> RemediationEngine:
    entry = cve_entry(
        id="CVE-2026-0666",
        title="<b>Titre</b> [t](javascript:alert(1))",
        summary="<script>alert(1)</script> `x` ```` y ``` z",
        steps=["[lien](javascript:alert(1))", "<img src=x onerror=alert(1)>"],
        snippets=[
            {
                "platform": "nginx",
                "code": "a\n```\nb\n````\n</code></pre><script>alert(1)</script>\n",
            }
        ],
        references=[
            "https://example.com/ok",
            'https://example.com/a"onmouseover="alert(1)',
            "https://example.com/p(a)",
        ],
        fixed_in=[{"component": "nginx", "version": "1.20.1"}],
    )
    return RemediationEngine(
        [KnowledgeDocument.model_validate(entry).root], clock=lambda: date(2026, 12, 5)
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
