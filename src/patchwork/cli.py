import asyncio
import os
import sqlite3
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
from patchwork.cve.service import CVEService
from patchwork.fingerprint.engine import FingerprintEngine
from patchwork.models import Component, CVEFinding, ReconObservation
from patchwork.recon.crawler import BoundedCrawler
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
) -> None:
    try:
        require_authorization(i_am_authorized)
    except AuthorizationError as error:
        typer.secho(f"{error}\n\n{LEGAL_WARNING}", err=True, fg=typer.colors.YELLOW)
        raise typer.Exit(code=ExitCode.USAGE_ERROR) from None

    typer.echo(f"Autorisation confirmée pour {target}.", err=True)
    try:
        observations = asyncio.run(
            _collect(target, allow_private=allow_private, max_pages=max_pages, max_depth=max_depth)
        )
    except (TargetSafetyError, httpx.HTTPError, TimeoutError) as error:
        typer.secho(f"Échec de la reconnaissance : {error}", err=True, fg=typer.colors.RED)
        raise typer.Exit(code=ExitCode.EXECUTION_ERROR) from None

    components = FingerprintEngine().detect(observations)
    typer.echo(f"{len(observations)} page(s) explorée(s).")
    if not components:
        typer.echo("Aucune technologie détectée.")
        return
    for component in components:
        version = component.version or "version inconnue"
        typer.echo(f"{component.name} — {version} — confiance : {component.confidence.value}")
    if not check_cve:
        return
    try:
        findings = asyncio.run(_assess(components))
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
    if not findings:
        typer.echo("Aucune CVE applicable détectée pour les versions reconnues.")
        return
    for finding in findings:
        enrichment = "KEV" if finding.kev else "non listée KEV"
        epss = f"{finding.epss:.3f}" if finding.epss is not None else "inconnu"
        typer.echo(
            f"{finding.cve_id} — {finding.component.name} {finding.component.version} — "
            f"{finding.severity.value} — priorité {finding.priority} — {enrichment} — EPSS {epss}"
        )


async def _collect(
    target: str,
    *,
    allow_private: bool,
    max_pages: int,
    max_depth: int,
) -> tuple[ReconObservation, ...]:
    limits = ScanLimits(max_pages=max_pages, max_depth=max_depth)
    async with TargetClient(limits=limits, allow_private=allow_private) as client:
        return await BoundedCrawler(client).crawl(target)


async def _assess(components: tuple[Component, ...]) -> tuple[CVEFinding, ...]:
    cache = SQLiteCache(CACHE_PATH)
    async with (
        NVDClient(cache, api_key=os.environ.get("NVD_API_KEY")) as nvd,
        KEVClient(cache) as kev,
        EPSSClient(cache) as epss,
    ):
        return await CVEService(nvd, kev, epss).assess(components)
