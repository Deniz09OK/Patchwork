import asyncio
import os
import sqlite3
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from enum import IntEnum, StrEnum
from pathlib import Path
from typing import Annotated

import httpx
import typer
from pydantic import SecretStr

from patchwork import __version__
from patchwork.active import ProbeRun, run_probes
from patchwork.adapt import (
    CACHE_WARNING,
    OLLAMA_MODEL,
    AIConfigError,
    AIPlan,
    AIRun,
    adapt_remediations,
    ai_with,
    prepare_ai,
    status_lines,
)
from patchwork.check_ai import Verdict, check_ai
from patchwork.config import ScanLimits
from patchwork.cve.cache import SQLiteCache
from patchwork.cve.correlate import NotCompared, is_partial, not_compared
from patchwork.cve.enrichment import EPSSClient, KEVClient
from patchwork.cve.nvd import NVDClient
from patchwork.cve.service import CVEAssessment, CVEService
from patchwork.distributions import package_caveat
from patchwork.exposure.interpret import ProbeResult
from patchwork.fingerprint.engine import FingerprintEngine
from patchwork.local_files import describe_os_error
from patchwork.models import Component, Confidence, CVEFinding, Severity
from patchwork.recon.crawler import BoundedCrawler, CrawlResult
from patchwork.remediation.engine import KnowledgeBaseError, RemediationEngine
from patchwork.report.build import build_report
from patchwork.report.files import (
    ReportFormat,
    ReportOutputError,
    ReportPlan,
    ReportWriteError,
    prepare,
    write_reports,
)
from patchwork.report.sanitize import sanitize_url
from patchwork.safety.authorization import AuthorizationError, require_authorization
from patchwork.safety.client import TargetClient
from patchwork.safety.errors import (
    AlwaysBlockedAddressError,
    InvalidTargetError,
    NonPublicAddressError,
    TargetSafetyError,
    describe_error,
)
from patchwork.safety.ownership import (
    ChallengeStore,
    InvalidOriginError,
    IssuedChallenge,
    Origin,
    OwnershipProof,
)
from patchwork.safety.policy import HostResolver, TargetPolicy
from patchwork.safety.verification import PinnedResolver, VerificationRefused, verify_ownership
from patchwork.settings import (
    LOCAL_PROVIDERS,
    ONLINE_PROVIDERS,
    Settings,
    SettingsError,
    create_settings_file,
    load_settings,
)

CACHE_PATH = Path.home() / ".patchwork" / "cache.sqlite3"
CHALLENGE_PATH = Path.home() / ".patchwork" / "challenges.json"
SETTINGS_PATH = Path.home() / ".patchwork" / ".env"
NEWLINE = chr(10)
PARAGRAPH = NEWLINE * 2


class ExitCode(IntEnum):
    SUCCESS = 0
    FINDINGS = 1
    USAGE_ERROR = 2
    EXECUTION_ERROR = 3


LEGAL_WARNING = (
    "Only scan systems that you own "
    "or for which you have explicit written authorization. "
    "Unauthorized scanning may be illegal."
)

app = typer.Typer(
    name="patchwork",
    help="Detect known vulnerabilities in an authorized web stack.",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,  # shown by default by Typer 0.20: they can hold a key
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


ai_app = typer.Typer(
    name="ai",
    help="Optional AI layer (off by default).",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
    context_settings={"help_option_names": ["-h", "--help"]},
)
app.add_typer(ai_app, name="ai")


@ai_app.command("status")
def ai_status() -> None:
    """Show the settings and the state of the optional AI layer. Sends no request."""
    settings = _load_settings()
    try:
        lines = status_lines(CACHE_PATH, SETTINGS_PATH, settings)
    except SettingsError as error:
        raise _usage_error(str(error)) from None
    for line in lines:
        typer.echo(line)


@ai_app.command("setup")
def ai_setup() -> None:
    """Create the private settings file, to fill in with a text editor. Sends no request."""
    try:
        created = create_settings_file(SETTINGS_PATH)
    except OSError as error:
        typer.secho(
            f"Could not write the settings file {SETTINGS_PATH}: {error.strerror or error}.",
            err=True,
            fg=typer.colors.RED,
        )
        raise typer.Exit(code=ExitCode.EXECUTION_ERROR) from None
    if created:
        typer.echo(f"Settings file created: {SETTINGS_PATH}")
    else:
        typer.echo(f"The settings file already exists, nothing was changed: {SETTINGS_PATH}")
    typer.echo("Open it, fill in what you need, then save it:")
    typer.echo(f'  {"notepad" if os.name == "nt" else "nano"} "{SETTINGS_PATH}"')
    typer.echo("To check it: patchwork ai status")


@ai_app.command("test")
def ai_test(
    ai_model: Annotated[
        str | None,
        typer.Option(
            "--ai-model",
            help=(
                "Name of the model to try, as in a scan (default: the one of the settings). Never "
                "write a key here."
            ),
        ),
    ] = None,
) -> None:
    """Try the chosen AI once, with a fixed example. Scans nothing."""
    settings = _load_settings()
    try:
        ai = ai_with(ai_model, settings)
        ai.require()
        if ai.model is not None:
            ai.provider()  # refuses an invalid name before it is displayed
    except SettingsError as error:
        raise _usage_error(str(error)) from None
    except AIConfigError as error:
        raise _usage_error(f"AI setting refused: {error}") from None
    engine = _load_engine()
    typer.echo(f"AI: {ai.program.label}")
    typer.echo(f"Address: {ai.shown_address}")
    typer.echo(f"Model: {ai.model or 'not set'}")
    if ai.model is not None:
        typer.echo(f"Waiting for its answer, {ai.time_limit:g} seconds at most.", err=True)
    result = asyncio.run(check_ai(ai, engine))
    if result.verdict is Verdict.WORKS:
        for line in result.lines:
            typer.echo(line)
        return
    for line in result.lines:
        typer.secho(line, err=True, fg=typer.colors.RED)
    setting = result.verdict is Verdict.SETTING
    raise typer.Exit(code=ExitCode.USAGE_ERROR if setting else ExitCode.EXECUTION_ERROR)


def _load_settings() -> Settings:
    """The settings of the user, or code 2 (a line is refused) or 3 (the file is unreadable)."""
    try:
        return load_settings(SETTINGS_PATH, os.environ)
    except SettingsError as error:
        raise _usage_error(str(error)) from None
    except OSError as error:
        message = f"Could not read the settings file: {describe_os_error(error)}."
        typer.secho(message, err=True, fg=typer.colors.RED)
        raise typer.Exit(code=ExitCode.EXECUTION_ERROR) from None


@app.command()
def verify(
    url: Annotated[
        str,
        typer.Argument(help="Origin of the target (scheme, host, optional port; no path)."),
    ],
    check: Annotated[
        bool,
        typer.Option(
            "--check",
            help=(
                "Check remotely that the published token proves control of the target "
                "(at most two requests). Requires --i-am-authorized."
            ),
        ),
    ] = False,
    i_am_authorized: Annotated[
        bool,
        typer.Option("--i-am-authorized", help="With --check: confirm you are authorized."),
    ] = False,
    allow_private: Annotated[
        bool,
        typer.Option(
            "--allow-private",
            help="With --check: allow private or loopback targets. Never unlocks "
            "link-local, unspecified, multicast, reserved (240.0.0.0/4), Teredo "
            "(2001::/32), translated IPv4 or cloud metadata addresses.",
        ),
    ] = False,
) -> None:
    """Create a local ownership challenge (24 h), or check its publication with --check.

    Without --check, no network request is made: the command only prepares the challenge.
    """
    try:
        origin = Origin.parse(url)
    except InvalidOriginError as error:
        raise _usage_error(
            f"Invalid origin: {error}. Example: https://example.org or https://example.org:8443."
        ) from None
    if check:
        _check_ownership(origin, i_am_authorized=i_am_authorized, allow_private=allow_private)
        return
    if i_am_authorized or allow_private:
        raise _usage_error("--i-am-authorized and --allow-private only make sense with --check.")
    store = ChallengeStore(CHALLENGE_PATH)
    try:
        issued = store.issue(origin)
    except OSError as error:
        typer.secho(
            f"Could not write the state file {CHALLENGE_PATH}: {error.strerror or error}.",
            err=True,
            fg=typer.colors.RED,
        )
        raise typer.Exit(code=ExitCode.EXECUTION_ERROR) from None
    for warning in store.warnings:
        typer.secho(f"Warning: {warning}.", err=True, fg=typer.colors.YELLOW)
    if not store.restricted_permissions:
        typer.secho(
            "Warning: restrictive permissions of the state file are not guaranteed on this "
            "system; it only contains the hash of the token, never the token.",
            err=True,
            fg=typer.colors.YELLOW,
        )
    typer.echo(_challenge_instructions(issued))


def _check_ownership(origin: Origin, *, i_am_authorized: bool, allow_private: bool) -> None:
    """Vérifie à distance la preuve de propriété ; l'autorisation est exigée avant toute requête."""
    try:
        require_authorization(i_am_authorized)
    except AuthorizationError as error:
        typer.secho(f"{error}{PARAGRAPH}{LEGAL_WARNING}", err=True, fg=typer.colors.YELLOW)
        raise typer.Exit(code=ExitCode.USAGE_ERROR) from None
    proof = _obtain_proof(origin, allow_private)
    addresses = ", ".join(proof.pinned_addresses)
    expires = proof.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ")
    if proof.status == "loopback_exempt":
        typer.echo(
            f"loopback_exempt: the ownership proof is waived for {origin} (addresses: "
            f"{addresses}). No request was sent."
        )
        return
    typer.echo(
        f"Ownership verified for {origin} (method: {proof.method.value}, "
        f"challenge identifier: {proof.fingerprint}).{NEWLINE}"
        f"Pinned addresses: {addresses}. Valid until {expires}."
    )


def _obtain_proof(origin: Origin, allow_private: bool) -> OwnershipProof:
    """Vérifie la propriété (seules requêtes permises avant la reconnaissance) ou quitte.

    Code 2 sans preuve valide (défi absent ou expiré, jeton non publié ou faux, HTTP sur un hôte
    public, adresse non publique sans ``--allow-private``) ; code 3 si la cible est injoignable.
    """
    store = ChallengeStore(CHALLENGE_PATH)
    try:
        proof = asyncio.run(verify_ownership(store, origin, allow_private=allow_private))
    except NonPublicAddressError as error:
        raise _address_refused(
            error, str(origin), action="Could not verify", always=ExitCode.USAGE_ERROR
        ) from None
    except VerificationRefused as error:
        typer.secho(f"{error}.", err=True, fg=typer.colors.RED)
        code = ExitCode.EXECUTION_ERROR if error.infrastructure else ExitCode.USAGE_ERROR
        raise typer.Exit(code=code) from None
    except (TargetSafetyError, httpx.HTTPError, TimeoutError) as error:
        typer.secho(f"Could not verify: {describe_error(error)}", err=True, fg=typer.colors.RED)
        raise typer.Exit(code=ExitCode.EXECUTION_ERROR) from None
    for warning in store.warnings:
        typer.secho(f"Warning: {warning}.", err=True, fg=typer.colors.YELLOW)
    return proof


def _address_refused(
    error: NonPublicAddressError, address: str, *, action: str, always: ExitCode
) -> typer.Exit:
    """Names the option that is missing (code 2), unless it would not help.

    An address that is always forbidden keeps the message of the policy, with the code ``always``.
    """
    if not isinstance(error, AlwaysBlockedAddressError):
        return _usage_error(
            f"{address} resolves to a non-public address: --allow-private is required for "
            "a lab target."
        )
    message = f"{action}: {error}"
    url = httpx.URL(address)
    if url.host in {"0.0.0.0", "::"}:  # what a server shows when it listens on every address
        port = "" if url.port is None else f":{url.port}"
        message += (
            f" For a server on this computer, use {url.scheme}://127.0.0.1{port} "
            "with --allow-private."
        )
    typer.secho(message, err=True, fg=typer.colors.RED)
    return typer.Exit(code=always)


def _challenge_instructions(issued: IssuedChallenge) -> str:
    challenge = issued.challenge
    origin = str(challenge.origin)
    expires = challenge.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [f"Ownership challenge created for {origin} (valid 24 h, until {expires})."]
    if issued.replaced:
        lines.append(
            "The previous challenge of this origin is replaced: its token is no longer valid."
        )
    lines += [
        "",
        "Token (shown only once; only its hash is kept on this machine):",
        f"  {issued.token}",
        f"Challenge identifier: {challenge.fingerprint}",
        "",
        "Publish the token on the target, by either method:",
        f"  1. File: {origin}/.well-known/patchwork-verify.txt, containing only the token.",
        f'  2. Tag: <meta name="patchwork-verify" content="{issued.token}"> in the <head> of '
        f"{origin}/.",
        "",
        "This command sends no request. Once the token is published, verify it with "
        '"patchwork verify <url> --check --i-am-authorized"; "patchwork scan --mode '
        'active-safe" verifies it again at every scan.',
    ]
    return "\n".join(lines)


class ScanMode(StrEnum):
    """Mode de scan : ``passive`` (défaut) ou ``active-safe`` (preuve de propriété, puis sondes)."""

    PASSIVE = "passive"
    ACTIVE_SAFE = "active-safe"


class AIChoice(StrEnum):
    """Value of ``--ai``. The settings say which AI, and must agree with this choice."""

    LOCAL = "local"
    ONLINE = "online"


class FailOn(StrEnum):
    """Seuils de --fail-on, sur le niveau qualitatif du score CVSS de base."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


_FAIL_ON_RANK = {FailOn.LOW: 1, FailOn.MEDIUM: 2, FailOn.HIGH: 3, FailOn.CRITICAL: 4}
_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def _usage_error(message: str) -> typer.Exit:
    typer.secho(message, err=True, fg=typer.colors.RED)
    return typer.Exit(code=ExitCode.USAGE_ERROR)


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
        typer.Option(
            "--allow-private",
            help="Allow scanning private addresses in a local lab. Never unlocks "
            "link-local (169.254.0.0/16, fe80::/10), unspecified (0.0.0.0/8, ::), "
            "multicast (224.0.0.0/4, ff00::/8), reserved (240.0.0.0/4, which includes "
            "255.255.255.255), Teredo (2001::/32), translated IPv4 (::ffff:0:0:0/96, "
            "64:ff9b:1::/48) or cloud metadata addresses.",
        ),
    ] = False,
    max_pages: Annotated[
        int,
        typer.Option(
            "--max-pages",
            min=1,
            max=100,
            help="Maximum number of pages requested, whether they succeed or fail.",
        ),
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
    report_formats: Annotated[
        list[ReportFormat] | None,
        typer.Option(
            "--format",
            help=(
                "Write a report in this format (markdown, html or json); repeatable. "
                "Without --format, no file is written."
            ),
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            help="Directory for the report files (created if needed; default: current directory).",
        ),
    ] = None,
    force: Annotated[
        bool,
        typer.Option("--force", help="Replace existing report files instead of refusing."),
    ] = False,
    mode: Annotated[
        ScanMode,
        typer.Option(
            "--mode",
            help=(
                "passive (default): ordinary GET and HEAD requests only. active-safe: first prove "
                "ownership (see `patchwork verify`), then run three fixed, read-only probes "
                "(/.git/HEAD, /server-status, directory listing of /)."
            ),
        ),
    ] = ScanMode.PASSIVE,
    fail_on_exposure: Annotated[
        bool,
        typer.Option(
            "--fail-on-exposure",
            help=(
                "With --mode active-safe: exit with code 1 if at least one exposure is confirmed. "
                "Incomplete probes (code 3) take priority."
            ),
        ),
    ] = False,
    fail_on: Annotated[
        FailOn | None,
        typer.Option(
            "--fail-on",
            help=(
                "With --check-cve: exit with code 1 if a finding has a CVSS base score rating at "
                "or above this level (low, medium, high or critical). Findings without a CVSS "
                "score, or to be verified manually, never count."
            ),
        ),
    ] = None,
    ai: Annotated[
        AIChoice | None,
        typer.Option(
            "--ai",
            help=(
                "Optional, off by default: explain each problem in simple words, with the AI of "
                "PATCHWORK_AI_PROVIDER, in the settings. `local`: an AI of this computer "
                f"(loopback only, nothing downloaded): {', '.join(LOCAL_PROVIDERS)}. `online`: a "
                f"service on the Internet, with your key and your agreement in the settings: "
                f"{', '.join(ONLINE_PROVIDERS)}; it receives the name and version of each "
                "component and the text of its fix, never the address of the site. Needs --format. "
                "The explanation is flagged as to be verified, and the steps always come from the "
                "knowledge base; if the AI is unavailable or rejected, there is a warning instead "
                "of the explanation and the exit code is unchanged."
            ),
        ),
    ] = None,
    ai_model: Annotated[
        str | None,
        typer.Option(
            "--ai-model",
            help=(
                "With --ai: name of the model (default: PATCHWORK_AI_MODEL in the "
                f"environment or in the settings file, then {OLLAMA_MODEL} for Ollama). Never "
                "write a key here."
            ),
        ),
    ] = None,
    no_ai_cache: Annotated[
        bool,
        typer.Option(
            "--no-ai-cache",
            help="With --ai: do not read or write the 30-day cache of explanations.",
        ),
    ] = False,
) -> None:
    """Scan an authorized target for technologies, versions and, with --check-cve, known CVEs."""
    try:
        require_authorization(i_am_authorized)
    except AuthorizationError as error:
        typer.secho(f"{error}\n\n{LEGAL_WARNING}", err=True, fg=typer.colors.YELLOW)
        raise typer.Exit(code=ExitCode.USAGE_ERROR) from None

    if allow_stale_cache and not check_cve:
        raise _usage_error("--allow-stale-cache only makes sense with --check-cve.")
    if fail_on is not None and not check_cve:
        raise _usage_error(
            "--fail-on only makes sense with --check-cve: without CVE correlation, no "
            "threshold could be reached."
        )
    if fail_on_exposure and mode is not ScanMode.ACTIVE_SAFE:
        raise _usage_error("--fail-on-exposure only makes sense with --mode active-safe.")
    if (output is not None or force) and not report_formats:
        raise _usage_error("--output and --force only make sense with --format.")
    if ai is None and (ai_model is not None or no_ai_cache):
        raise _usage_error("--ai-model and --no-ai-cache only make sense with --ai.")
    if ai is not None and not report_formats:
        raise _usage_error(
            "--ai only makes sense with --format: the explanations only appear in the reports."
        )
    # Only read when the scan needs them, and checked before any request.
    settings = _load_settings() if ai is not None or check_cve else Settings()
    ai_plan = _prepare_ai(ai, ai_model, no_ai_cache, settings)
    api_key = _nvd_key(settings) if check_cve else None
    target = _checked_target(target)
    origin = _origin_of(target) if mode is ScanMode.ACTIVE_SAFE else None
    plan, engine = _prepare_reports(report_formats, output, force)

    typer.echo(f"Authorization confirmed for {sanitize_url(target)}.", err=True)
    # Mode actif : la preuve de propriété précède la reconnaissance et toute sonde. Sans preuve
    # valide, la commande s'arrête ici (code 2) : aucune reconnaissance, aucune sonde.
    proof: OwnershipProof | None = None
    if origin is not None:
        typer.echo(f"active-safe mode: verifying ownership of {origin}.", err=True)
        proof = _obtain_proof(origin, allow_private)
        typer.echo(f"Ownership proof: {proof.status} ({proof.method.value}).", err=True)
    # Mode actif : la reconnaissance ne se connecte qu'aux adresses épinglées par la preuve.
    pinned = {"resolver": PinnedResolver(proof.pinned_addresses)} if proof is not None else {}
    try:
        crawl = asyncio.run(
            _collect(
                target,
                allow_private=allow_private,
                max_pages=max_pages,
                max_depth=max_depth,
                **pinned,
            )
        )
    except NonPublicAddressError as error:
        raise _address_refused(
            error,
            sanitize_url(target),
            action="Reconnaissance failed",
            always=ExitCode.EXECUTION_ERROR,
        ) from None
    except (TargetSafetyError, httpx.HTTPError, TimeoutError) as error:
        message = f"Reconnaissance failed: {describe_error(error)}"
        typer.secho(message, err=True, fg=typer.colors.RED)
        raise typer.Exit(code=ExitCode.EXECUTION_ERROR) from None

    components = FingerprintEngine().detect(crawl.observations)
    typer.echo(f"{len(crawl.observations)} page(s) explored.")
    statuses = {page.http.url: page.http.status_code for page in crawl.observations}
    for crawl_error in crawl.errors:
        status = statuses.get(crawl_error.url)
        if status is None:
            state = "page not explored"
        else:
            state = "page partly explored" if status < 400 else "error page explored"
        typer.secho(
            f"Warning: {state} {sanitize_url(crawl_error.url)}: {crawl_error.message}",
            err=True,
            fg=typer.colors.YELLOW,
        )
    unreadable = sum(len(page.unreadable_cookies) for page in crawl.observations)
    if unreadable:
        typer.secho(
            f"Warning: {unreadable} Set-Cookie header(s) without a cookie name were ignored.",
            err=True,
            fg=typer.colors.YELLOW,
        )
    if crawl.interrupted:
        typer.secho(
            "Warning: the results are partial.",
            err=True,
            fg=typer.colors.YELLOW,
        )
    # Une exploration partielle (arrêtée avant la fin, page de départ en erreur, page lue en
    # partie...) ou sans aucune page est incomplète : code 3.
    complete = bool(crawl.observations) and not crawl.interrupted
    exit_code = ExitCode.SUCCESS if complete else ExitCode.EXECUTION_ERROR

    probe_run: ProbeRun | None = None
    if proof is not None:
        probe_run = asyncio.run(run_probes(proof, allow_private=allow_private))
        _report_probes(probe_run)
        if probe_run.incomplete:
            exit_code = ExitCode.EXECUTION_ERROR  # résultats partiels : code 3

    assessment: CVEAssessment | None = None
    if not crawl.observations:
        typer.echo("No page was explored: the technologies of the target were not analyzed.")
    elif not components:
        typer.echo("No technology detected.")
        if check_cve:
            typer.echo("Nothing was compared with the CVEs.")
    else:
        for component in components:
            version = component.version or "unknown version"
            if is_partial(component.name, component.version):
                version += " (partial version)"
            typer.echo(f"{component.name} - {version} - confidence: {component.confidence.value}")
        if check_cve:
            try:
                assessment = asyncio.run(
                    _assess(components, allow_stale=allow_stale_cache, api_key=api_key)
                )
            except sqlite3.Error as error:
                message = f"CVE correlation failed: {_describe_cache_error(error)}"
                typer.secho(message, err=True, fg=typer.colors.RED)
                raise typer.Exit(code=ExitCode.EXECUTION_ERROR) from None
            except OSError as error:  # the folder of the cache: only a local path is named
                message = f"CVE correlation failed: {describe_os_error(error)}."
                typer.secho(message, err=True, fg=typer.colors.RED)
                raise typer.Exit(code=ExitCode.EXECUTION_ERROR) from None
            except (httpx.HTTPError, ValueError) as error:
                message = f"CVE correlation failed: {describe_error(error)}"
                typer.secho(message, err=True, fg=typer.colors.RED)
                raise typer.Exit(code=ExitCode.EXECUTION_ERROR) from None
            verdict = _report_assessment(assessment, components, allow_stale=allow_stale_cache)
            if verdict is not ExitCode.SUCCESS:
                exit_code = ExitCode.EXECUTION_ERROR
        else:
            typer.echo(
                "The CVEs were not checked: add --check-cve to look for known vulnerabilities."
            )

    # L'explication par IA n'a lieu qu'à la demande et n'influence jamais le code de sortie : un
    # repli (IA indisponible, lente, rejetée, cache en panne) n'est qu'un avertissement.
    ai_run: AIRun | None = None
    if plan is not None and engine is not None and ai_plan is not None:
        ai_run = _adapt(ai_plan, engine, components, assessment)

    # Les rapports sont écrits même si le scan est partiel ou si un seuil est atteint : ils
    # documentent justement l'état dégradé.
    if plan is not None and engine is not None:
        written = _write_reports(
            plan,
            engine,
            target=target,
            limits=ScanLimits(max_pages=max_pages, max_depth=max_depth),
            allow_private=allow_private,
            crawl=crawl,
            components=components,
            assessment=assessment,
            correlation_requested=check_cve,
            ownership=proof,
            probe_results=probe_run.results if probe_run is not None else None,
            ai=ai_run,
        )
        if not written:
            exit_code = ExitCode.EXECUTION_ERROR
    elif (assessment is not None and assessment.findings) or (
        probe_run is not None and probe_run.exposed
    ):
        typer.echo(
            "To read the fixes that Patchwork knows, run again with --format html.", err=True
        )

    # Priorité des codes : 3 (erreur d'exécution ou résultats partiels) avant 1 (seuil atteint ou
    # exposition confirmée avec --fail-on-exposure) ; une exposition seule ne change jamais le code.
    if exit_code is ExitCode.SUCCESS and (
        (fail_on is not None and _threshold_reached(assessment, fail_on))
        or (fail_on_exposure and probe_run is not None and bool(probe_run.exposed))
    ):
        exit_code = ExitCode.FINDINGS
    if exit_code is not ExitCode.SUCCESS:
        raise typer.Exit(code=exit_code)


def _checked_target(typed: str) -> str:
    """The address to scan, or code 2 before any request.

    The message does not repeat what was typed: it can hold a password.
    """
    target = typed.strip()
    try:
        TargetPolicy().validate_url(target)
    except InvalidTargetError as error:
        raise _usage_error(f"{error} Example: https://your-site.example/.") from None
    return target


def _describe_cache_error(error: sqlite3.Error) -> str:
    """Only advises to delete the cache if it is damaged, or if SQLite gives no code."""
    code = getattr(error, "sqlite_errorcode", None)
    kind = None if code is None else code & 0xFF  # the rest of the number is a detail
    if kind in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}:
        return f"another program is using the local cache {CACHE_PATH} ({error}). Try again later."
    advice = ""
    if kind in {None, sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB}:
        advice = " Delete this file to recreate it."
    return f"the local cache {CACHE_PATH} is unusable ({error}).{advice}"


def _prepare_reports(
    formats: list[ReportFormat] | None, output: Path | None, force: bool
) -> tuple[ReportPlan | None, RemediationEngine | None]:
    """Vérifie la destination et charge la base AVANT le scan : aucune requête inutile."""
    if not formats:
        return None, None
    try:
        plan = prepare(formats, Path(".") if output is None else output, force=force)
    except ReportOutputError as error:
        raise _usage_error(str(error)) from None
    return plan, _load_engine()


def _load_engine() -> RemediationEngine:
    try:
        return RemediationEngine.from_knowledge_base()
    except KnowledgeBaseError as error:
        typer.secho(f"Unusable remediation knowledge base: {error}", err=True, fg=typer.colors.RED)
        raise typer.Exit(code=ExitCode.EXECUTION_ERROR) from None


def _write_reports(
    plan: ReportPlan,
    engine: RemediationEngine,
    *,
    target: str,
    limits: ScanLimits,
    allow_private: bool,
    crawl: CrawlResult,
    components: tuple[Component, ...],
    assessment: CVEAssessment | None,
    correlation_requested: bool,
    ownership: OwnershipProof | None = None,
    probe_results: Sequence[ProbeResult] | None = None,
    ai: AIRun | None = None,
) -> bool:
    report = build_report(
        target=target,
        limits=limits,
        allow_private=allow_private,
        crawl=crawl,
        components=components,
        assessment=assessment,
        engine=engine,
        correlation_requested=correlation_requested,
        ownership=ownership,
        probe_results=probe_results,
        ai=ai.context if ai is not None else None,
    )
    try:
        paths = write_reports(report, plan)
    except ReportWriteError as error:
        typer.secho(
            f"Could not write the report: {error}. No incomplete file was left behind.",
            err=True,
            fg=typer.colors.RED,
        )
        return False
    for path in paths:
        typer.echo(f"Report written: {path}", err=True)
    return True


def _nvd_key(settings: Settings) -> SecretStr | None:
    try:
        return settings.nvd_key()
    except SettingsError as error:
        raise _usage_error(str(error)) from None


def _prepare_ai(
    choice: AIChoice | None, model: str | None, no_cache: bool, settings: Settings
) -> AIPlan | None:
    """Valide l'IA AVANT le scan : aucune requête n'est envoyée ici."""
    if choice is None:
        return None
    try:
        return prepare_ai(
            model,
            no_cache=no_cache,
            settings=settings,
            online=choice is AIChoice.ONLINE,
            on_wait=lambda message: typer.echo(message, err=True),
        )
    except SettingsError as error:
        raise _usage_error(str(error)) from None
    except AIConfigError as error:
        raise _usage_error(f"AI setting refused: {error}") from None


def _adapt(
    plan: AIPlan,
    engine: RemediationEngine,
    components: tuple[Component, ...],
    assessment: CVEAssessment | None,
) -> AIRun:
    """Fait expliquer les remédiations par l'IA, puis affiche le bilan et les avertissements fixes.

    Les erreurs prévues de l'IA et du stockage du cache sont déjà converties en replis ; toute autre
    exception (erreur de programmation, annulation) se propage volontairement.
    """
    if plan.host is None:
        requested = (
            f"Local AI explanations requested ({plan.label} on this computer, model {plan.model})."
        )
    else:
        requested = (
            f"Online AI explanations requested ({plan.label}, model {plan.model}): the name and "
            f"version of each component and the text of its fix go to {plan.host}, never the "
            "address of the site."
        )
    typer.echo(requested, err=True)
    run = asyncio.run(
        adapt_remediations(
            engine,
            components,
            assessment,
            plan=plan,
            open_cache=lambda: SQLiteCache(CACHE_PATH),
            on_text=lambda position, total: typer.echo(
                f"AI explanation: text {position} of {total}.", err=True
            ),
        )
    )
    typer.echo(
        f"AI explanations: {run.adapted} remediation(s) explained, {run.fallback} without an "
        "explanation.",
        err=True,
    )
    for warning in run.warnings:
        typer.secho(f"Warning: {warning}", err=True, fg=typer.colors.YELLOW)
    for problem in run.problems:
        typer.secho(f"Warning: {problem}", err=True, fg=typer.colors.YELLOW)
    if run.given_up:
        typer.secho(
            f"Warning: {plan.label} was no longer called for the rest of the scan.",
            err=True,
            fg=typer.colors.YELLOW,
        )
    if run.cache_failed:
        typer.secho(f"Warning: {CACHE_WARNING}", err=True, fg=typer.colors.YELLOW)
    if run.problems:  # the AI itself failed: a text that the checks refuse is not a problem
        typer.echo(f"To find out what to do: {plan.test_command}", err=True)
    return run


def _origin_of(target: str) -> Origin:
    """Origine (schéma, hôte, port) de la cible : c'est elle que la preuve et les sondes visent."""
    try:
        url = httpx.URL(target)
        host = url.host
        if url.scheme not in {"http", "https"} or not host or url.userinfo:
            raise ValueError(target)
        if ":" in host:
            host = f"[{host}]"
        port = f":{url.port}" if url.port is not None else ""
        return Origin.parse(f"{url.scheme}://{host}{port}")
    except (httpx.InvalidURL, ValueError):
        raise _usage_error(
            "The target URL is invalid for active-safe mode: http(s) scheme, host, optional "
            "port, without credentials."
        ) from None


def _report_probes(run: ProbeRun) -> None:
    """Journal des sondes : identifiants, résultats et signatures, jamais de contenu de réponse."""
    for result in run.results:
        details = [result.outcome.value]
        if result.status_code is not None:
            details.append(f"HTTP {result.status_code}")
        if result.signature is not None:
            details.append(f"signature {result.signature.value}")
        details.append(result.reason.value)
        typer.echo(f"Probe {result.probe_id.value} - " + " - ".join(details))
    if run.exposed:
        typer.secho(
            f"Warning: {len(run.exposed)} configuration exposure(s) confirmed. "
            "An observed exposure does not prove that it was exploited.",
            err=True,
            fg=typer.colors.YELLOW,
        )
    for problem in dict.fromkeys(run.problems):
        typer.secho(f"Warning: probes halted: {problem}.", err=True, fg=typer.colors.YELLOW)
    if run.incomplete:
        typer.secho(
            "Warning: at least one probe has no conclusion; the results are "
            'partial (a probe that did not run is never "not exposed").',
            err=True,
            fg=typer.colors.YELLOW,
        )


def _threshold_reached(assessment: CVEAssessment | None, threshold: FailOn) -> bool:
    """Vrai si un finding a un score CVSS dont le niveau atteint le seuil.

    Un finding sans score CVSS n'est jamais compté : son niveau « info » est une valeur par
    défaut, pas une mesure. A CVE that is to be verified never counts either: nothing says that it
    concerns the target.
    """
    if assessment is None:
        return False
    limit = _FAIL_ON_RANK[threshold]
    return any(
        finding.cvss is not None
        and finding.confidence is not Confidence.POSSIBLE
        and _SEVERITY_RANK[finding.severity] >= limit
        for finding in assessment.findings
    )


def _report_assessment(
    assessment: CVEAssessment, components: Iterable[Component], *, allow_stale: bool
) -> ExitCode:
    """Affiche le résultat de la corrélation ; retourne 3 s'il est incomplet, sinon 0.

    Each component that was not compared is named, with the reason. Only the lack of an answer from
    the NVD makes the result incomplete: a technology that is never compared does not.
    """
    if assessment.findings:
        for finding in assessment.findings:
            typer.echo(_format_finding(finding, assessment))
    elif assessment.assessed:
        typer.echo("No applicable CVE was found for the assessed components.")
    elif not assessment.unassessed:
        typer.echo("Nothing was compared with the CVEs.")
    for reason, names in _not_compared(components).items():
        typer.echo(f"Not compared with the CVEs ({reason.value}): {', '.join(names)}.")
    if assessment.unassessed and not assessment.assessed:
        hint = (
            " No cached data is available either."
            if allow_stale
            else " Run again with --allow-stale-cache to accept a stale cache."
        )
        cause = (
            "source unreachable or results incomplete or inconsistent, and no fresh data in cache"
            if assessment.incomplete
            else "source unreachable and no fresh data in cache"
        )
        typer.secho(
            f"CVE correlation failed: no NVD data available ({cause}).{hint}",
            err=True,
            fg=typer.colors.RED,
        )
    for warning in _assessment_warnings(assessment):
        typer.secho(f"Warning: {warning}", err=True, fg=typer.colors.YELLOW)
    return ExitCode.SUCCESS if assessment.complete else ExitCode.EXECUTION_ERROR


def _not_compared(components: Iterable[Component]) -> dict[NotCompared, list[str]]:
    """The components whose CVEs were never searched, by reason."""
    names: dict[NotCompared, list[str]] = {}
    for component in components:
        reason = not_compared(component.name, component.version)
        if reason is not None:
            label = f"{component.name} {component.version}" if component.version else component.name
            names.setdefault(reason, []).append(label)
    return names


def _format_finding(finding: CVEFinding, assessment: CVEAssessment) -> str:
    if finding.kev is None:
        enrichment = "KEV unavailable"
    else:
        enrichment = "KEV" if finding.kev else "not listed in KEV"
    if not assessment.epss_available:
        epss = "unavailable"
    else:
        epss = f"{finding.epss:.3f}" if finding.epss is not None else "unknown"
    severity = finding.severity.value if finding.cvss is not None else "no CVSS score"
    incomplete = not assessment.kev_available or not assessment.epss_available
    priority = f"priority {finding.priority}" + (" (incomplete)" if incomplete else "")
    line = (
        f"{finding.cve_id} - {finding.component.name} {finding.component.version} - "
        f"{severity} - {priority} - {enrichment} - EPSS {epss} - "
        f"confidence: {finding.confidence.value}"
    )
    if finding.confidence is Confidence.POSSIBLE:
        line += " (to be verified manually)"
    line += "".join(f" - {reason}" for reason in finding.to_verify)
    if assessment.stale_sources:
        line += f" - stale data: {', '.join(sorted(assessment.stale_sources))}"
    return line


def _assessment_warnings(assessment: CVEAssessment) -> list[str]:
    concerned = dict.fromkeys(finding.component for finding in assessment.findings)
    warnings = [caveat for component in concerned if (caveat := package_caveat(component))]
    for source, fetched_at in sorted(assessment.stale_sources.items()):
        moment = datetime.fromtimestamp(fetched_at, UTC).strftime("%Y-%m-%d %H:%M UTC")
        warnings.append(
            f"stale {source.upper()} data (fetched on {moment}), used for lack of an "
            "available source; it is not up to date."
        )
    if assessment.findings and not assessment.kev_available:
        warnings.append(
            "CISA KEV unavailable: active exploitation could not be verified and the "
            "priorities are incomplete."
        )
    if assessment.findings and not assessment.epss_available:
        warnings.append(
            "FIRST EPSS unavailable: the exploitation probabilities are unknown and the "
            "priorities are incomplete."
        )
    unreachable = [item for item in assessment.unassessed if item not in assessment.incomplete]
    if unreachable:
        warnings.append(
            f"NVD unavailable for: {_component_names(unreachable)}. These components were not "
            "assessed; the absence of CVEs shown does not apply to them."
        )
    if assessment.incomplete:
        warnings.append(
            f"NVD: incomplete result for: {_component_names(assessment.incomplete)} "
            "(pagination interrupted, page limit reached or inconsistent values). These "
            "components were not assessed, no partial CVE is shown; the absence of CVEs shown "
            "does not apply to them."
        )
    return warnings


def _component_names(components: Iterable[Component]) -> str:
    return ", ".join(f"{component.name} {component.version}" for component in components)


async def _collect(
    target: str,
    *,
    allow_private: bool,
    max_pages: int,
    max_depth: int,
    resolver: HostResolver | None = None,
) -> CrawlResult:
    limits = ScanLimits(max_pages=max_pages, max_depth=max_depth)
    async with TargetClient(
        limits=limits, allow_private=allow_private, resolver=resolver
    ) as client:
        return await BoundedCrawler(client).crawl(target)


async def _assess(
    components: tuple[Component, ...], *, allow_stale: bool, api_key: SecretStr | None
) -> CVEAssessment:
    cache = SQLiteCache(CACHE_PATH)
    async with (
        NVDClient(
            cache,
            api_key=None if api_key is None else api_key.get_secret_value(),
            allow_stale=allow_stale,
        ) as nvd,
        KEVClient(cache, allow_stale=allow_stale) as kev,
        EPSSClient(cache, allow_stale=allow_stale) as epss,
    ):
        return await CVEService(nvd, kev, epss).assess(components)
