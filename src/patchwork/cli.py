import asyncio
import os
import sqlite3
from datetime import UTC, datetime
from enum import IntEnum
from pathlib import Path
from typing import Annotated

import httpx
import typer

from patchwork import __version__
from patchwork.config import ScanLimits
from patchwork.cve.cache import SQLiteCache
from patchwork.cve.enrichment import EPSSClient, KEVClient
from patchwork.cve.nvd import NVDClient
from patchwork.cve.service import CVEAssessment, CVEService
from patchwork.fingerprint.engine import FingerprintEngine
from patchwork.models import Component, Confidence, CVEFinding
from patchwork.recon.crawler import BoundedCrawler, CrawlResult
from patchwork.safety.authorization import AuthorizationError, require_authorization
from patchwork.safety.client import TargetClient
from patchwork.safety.errors import TargetSafetyError

CACHE_PATH = Path.home() / ".patchwork" / "cache.sqlite3"


class ExitCode(IntEnum):
    SUCCESS = 0
    FINDINGS = 1
    USAGE_ERROR = 2
    EXECUTION_ERROR = 3


LEGAL_WARNING = (
    "Ne scannez que des systèmes dont vous êtes propriétaire "
    "ou pour lesquels vous avez une autorisation écrite explicite. "
    "Un scan non autorisé peut être illégal."
)

app = typer.Typer(
    name="patchwork",
    help="Detect known vulnerabilities in an authorized web stack.",
    no_args_is_help=True,
    context_settings={"help_option_names": ["-h", "--help"]},
)


def show_version(value: bool) -> None:
    if value:
        typer.echo(f"patchwork {__version__}")
        raise typer.Exit(code=ExitCode.SUCCESS)


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=show_version, is_eager=True, help="Show the version."),
    ] = False,
) -> None:
    pass


@app.command()
def scan(
    target: Annotated[str, typer.Argument(help="URL of the authorized target.")],
    i_am_authorized: Annotated[
        bool,
        typer.Option(
            "--i-am-authorized",
            help="Confirm that you own the target or have explicit written authorization.",
        ),
    ] = False,
    allow_private: Annotated[
        bool,
        typer.Option("--allow-private", help="Allow scanning private addresses in a local lab."),
    ] = False,
    max_pages: Annotated[
        int,
        typer.Option("--max-pages", min=1, max=100, help="Maximum number of pages to crawl."),
    ] = 25,
    max_depth: Annotated[
        int,
        typer.Option("--max-depth", min=0, max=3, help="Maximum crawl depth."),
    ] = 2,
    check_cve: Annotated[
        bool,
        typer.Option("--check-cve", help="Check detected versions against NVD, CISA KEV and EPSS."),
    ] = False,
    allow_stale_cache: Annotated[
        bool,
        typer.Option(
            "--allow-stale-cache",
            help=(
                "With --check-cve: if a public source is unavailable, accept expired cached "
                "data, clearly marked as stale."
            ),
        ),
    ] = False,
) -> None:
    try:
        require_authorization(i_am_authorized)
    except AuthorizationError as error:
        typer.secho(f"{error}\n\n{LEGAL_WARNING}", err=True, fg=typer.colors.YELLOW)
        raise typer.Exit(code=ExitCode.USAGE_ERROR) from None

    if allow_stale_cache and not check_cve:
        typer.secho(
            "--allow-stale-cache n'a de sens qu'avec --check-cve.",
            err=True,
            fg=typer.colors.RED,
        )
        raise typer.Exit(code=ExitCode.USAGE_ERROR)

    typer.echo(f"Autorisation confirmée pour {target}.", err=True)
    try:
        crawl = asyncio.run(
            _collect(target, allow_private=allow_private, max_pages=max_pages, max_depth=max_depth)
        )
    except (TargetSafetyError, httpx.HTTPError, TimeoutError) as error:
        typer.secho(f"Échec de la reconnaissance : {error}", err=True, fg=typer.colors.RED)
        raise typer.Exit(code=ExitCode.EXECUTION_ERROR) from None

    components = FingerprintEngine().detect(crawl.observations)
    typer.echo(f"{len(crawl.observations)} page(s) explorée(s).")
    for crawl_error in crawl.errors:
        typer.secho(
            f"Avertissement : page non explorée {crawl_error.url} : {crawl_error.message}",
            err=True,
            fg=typer.colors.YELLOW,
        )
    if crawl.interrupted:
        typer.secho(
            "Avertissement : l'exploration s'est arrêtée avant la fin ; "
            "les résultats sont partiels.",
            err=True,
            fg=typer.colors.YELLOW,
        )

    def finish() -> None:
        # Une exploration interrompue par une erreur de scan est incomplète : code 3.
        if crawl.interrupted:
            raise typer.Exit(code=ExitCode.EXECUTION_ERROR)

    if not components:
        typer.echo("Aucune technologie détectée.")
        finish()
        return
    for component in components:
        version = component.version or "version inconnue"
        typer.echo(f"{component.name} — {version} — confiance : {component.confidence.value}")
    if not check_cve:
        finish()
        return
    try:
        assessment = asyncio.run(_assess(components, allow_stale=allow_stale_cache))
    except sqlite3.Error as error:
        typer.secho(
            f"Échec de la corrélation CVE : le cache local {CACHE_PATH} est inutilisable "
            f"({error}). Supprimez ce fichier pour le recréer.",
            err=True,
            fg=typer.colors.RED,
        )
        raise typer.Exit(code=ExitCode.EXECUTION_ERROR) from None
    except (httpx.HTTPError, OSError, ValueError) as error:
        typer.secho(f"Échec de la corrélation CVE : {error}", err=True, fg=typer.colors.RED)
        raise typer.Exit(code=ExitCode.EXECUTION_ERROR) from None
    _report_assessment(assessment, allow_stale=allow_stale_cache)
    finish()


def _report_assessment(assessment: CVEAssessment, *, allow_stale: bool) -> None:
    if assessment.unassessed and not assessment.assessed:
        hint = (
            " Aucune donnée en cache n'est disponible non plus."
            if allow_stale
            else " Relancez avec --allow-stale-cache pour accepter un cache périmé."
        )
        typer.secho(
            "Échec de la corrélation CVE : aucune donnée NVD disponible (source injoignable "
            f"et aucune donnée fraîche en cache).{hint}",
            err=True,
            fg=typer.colors.RED,
        )
        raise typer.Exit(code=ExitCode.EXECUTION_ERROR)

    if assessment.findings:
        for finding in assessment.findings:
            typer.echo(_format_finding(finding, assessment))
    else:
        scope = "les composants évalués" if assessment.unassessed else "les versions reconnues"
        typer.echo(f"Aucune CVE applicable détectée pour {scope}.")
    warnings = _assessment_warnings(assessment)
    for warning in warnings:
        typer.secho(f"Avertissement : {warning}", err=True, fg=typer.colors.YELLOW)
    if not assessment.complete:
        raise typer.Exit(code=ExitCode.EXECUTION_ERROR)


def _format_finding(finding: CVEFinding, assessment: CVEAssessment) -> str:
    if finding.kev is None:
        enrichment = "KEV indisponible"
    else:
        enrichment = "KEV" if finding.kev else "non listée KEV"
    if not assessment.epss_available:
        epss = "indisponible"
    else:
        epss = f"{finding.epss:.3f}" if finding.epss is not None else "inconnu"
    incomplete = not assessment.kev_available or not assessment.epss_available
    priority = f"priorité {finding.priority}" + (" (incomplète)" if incomplete else "")
    line = (
        f"{finding.cve_id} — {finding.component.name} {finding.component.version} — "
        f"{finding.severity.value} — {priority} — {enrichment} — EPSS {epss} — "
        f"confiance : {finding.confidence.value}"
    )
    if finding.confidence is Confidence.POSSIBLE:
        line += " (à vérifier manuellement)"
    if assessment.stale_sources:
        line += f" — données périmées : {', '.join(sorted(assessment.stale_sources))}"
    return line


def _assessment_warnings(assessment: CVEAssessment) -> list[str]:
    warnings: list[str] = []
    for source, fetched_at in sorted(assessment.stale_sources.items()):
        moment = datetime.fromtimestamp(fetched_at, UTC).strftime("%Y-%m-%d %H:%M UTC")
        warnings.append(
            f"données {source.upper()} périmées (récupérées le {moment}), utilisées faute de "
            "source disponible ; elles ne sont pas à jour."
        )
    if assessment.findings and not assessment.kev_available:
        warnings.append(
            "CISA KEV indisponible : l'exploitation active n'a pas pu être vérifiée et les "
            "priorités sont incomplètes."
        )
    if assessment.findings and not assessment.epss_available:
        warnings.append(
            "FIRST EPSS indisponible : les probabilités d'exploitation sont inconnues et les "
            "priorités sont incomplètes."
        )
    if assessment.unassessed:
        names = ", ".join(
            f"{component.name} {component.version}" for component in assessment.unassessed
        )
        warnings.append(
            f"NVD indisponible pour : {names}. Ces composants n'ont pas été évalués ; "
            "l'absence de CVE affichée ne les concerne pas."
        )
    return warnings


async def _collect(
    target: str,
    *,
    allow_private: bool,
    max_pages: int,
    max_depth: int,
) -> CrawlResult:
    limits = ScanLimits(max_pages=max_pages, max_depth=max_depth)
    async with TargetClient(limits=limits, allow_private=allow_private) as client:
        return await BoundedCrawler(client).crawl(target)


async def _assess(components: tuple[Component, ...], *, allow_stale: bool) -> CVEAssessment:
    cache = SQLiteCache(CACHE_PATH)
    async with (
        NVDClient(cache, api_key=os.environ.get("NVD_API_KEY"), allow_stale=allow_stale) as nvd,
        KEVClient(cache, allow_stale=allow_stale) as kev,
        EPSSClient(cache, allow_stale=allow_stale) as epss,
    ):
        return await CVEService(nvd, kev, epss).assess(components)
