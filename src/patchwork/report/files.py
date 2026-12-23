"""Écriture sûre des rapports sur disque.

- noms de fichiers fixes, indépendants de la cible ;
- aucun écrasement sans ``force``, même si plusieurs formats sont demandés ;
- chaque fichier est écrit dans un fichier temporaire du même dossier puis remplacé de façon
  atomique : un rapport n'est jamais à moitié écrit, et aucun fichier temporaire ne subsiste
  après un échec ;
- si l'écriture d'un des formats échoue, les fichiers créés par cet appel sont supprimés.
"""

import contextlib
import os
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

import patchwork
from patchwork.remediation.loader import default_knowledge_root
from patchwork.report.export import render_json
from patchwork.report.html import render_html
from patchwork.report.markdown import render_markdown
from patchwork.report.model import Report


class ReportFormat(StrEnum):
    MARKDOWN = "markdown"
    HTML = "html"
    JSON = "json"


FILENAMES: dict[ReportFormat, str] = {
    ReportFormat.JSON: "patchwork-report.json",
    ReportFormat.MARKDOWN: "patchwork-report.md",
    ReportFormat.HTML: "patchwork-report.html",
}
RENDERERS: dict[ReportFormat, Callable[[Report], str]] = {
    ReportFormat.JSON: render_json,
    ReportFormat.MARKDOWN: render_markdown,
    ReportFormat.HTML: render_html,
}


class ReportOutputError(Exception):
    """Destination refusée avant tout scan (dossier réservé, fichier existant...) : usage."""


class ReportWriteError(Exception):
    """Échec d'écriture : le rapport n'a pas été produit (ou l'a été partiellement retiré)."""


@dataclass(frozen=True, slots=True)
class ReportPlan:
    formats: tuple[ReportFormat, ...]
    directory: Path
    force: bool

    def destination(self, report_format: ReportFormat) -> Path:
        return self.directory / FILENAMES[report_format]


def unique_formats(formats: Iterable[ReportFormat]) -> tuple[ReportFormat, ...]:
    """Formats demandés sans doublon, dans un ordre fixe (json, markdown, html)."""
    requested = set(formats)
    return tuple(item for item in FILENAMES if item in requested)


def _reserved_directories() -> tuple[Path, ...]:
    return (
        Path(patchwork.__file__).resolve().parent,
        default_knowledge_root().resolve(),
    )


def prepare(formats: Iterable[ReportFormat], directory: Path, *, force: bool) -> ReportPlan:
    """Vérifie la destination sans rien écrire ; lève ReportOutputError si elle est refusée."""
    selected = unique_formats(formats)
    resolved = directory.resolve()
    for reserved in _reserved_directories():
        if resolved == reserved or reserved in resolved.parents:
            raise ReportOutputError(
                f"The directory {directory} belongs to the code or to the knowledge base of "
                "Patchwork: choose another directory with --output."
            )
    if directory.exists() and not directory.is_dir():
        raise ReportOutputError(f"{directory} exists and is not a directory.")
    plan = ReportPlan(selected, directory, force)
    for report_format in selected:
        destination = plan.destination(report_format)
        if destination.is_dir():
            raise ReportOutputError(f"{destination} is a directory: cannot write to it.")
        if destination.exists() and not force:
            raise ReportOutputError(
                f"{destination} already exists: no file is overwritten without --force."
            )
    return plan


def write_reports(report: Report, plan: ReportPlan) -> list[Path]:
    """Écrit les rapports demandés ; retourne les chemins écrits."""
    # Tout est rendu avant d'écrire quoi que ce soit : une erreur de rendu n'écrit rien.
    rendered = {item: RENDERERS[item](report).encode("utf-8") for item in plan.formats}
    created: list[Path] = []
    written: list[Path] = []
    try:
        plan.directory.mkdir(parents=True, exist_ok=True)
        for report_format, data in rendered.items():
            destination = plan.destination(report_format)
            existed = destination.exists()
            _write_atomic(destination, data, force=plan.force)
            if not existed:
                created.append(destination)
            written.append(destination)
    except OSError as error:
        for path in created:
            with contextlib.suppress(OSError):
                path.unlink()
        raise ReportWriteError(_describe(error)) from error
    return written


def _describe(error: OSError) -> str:
    if isinstance(error, FileExistsError):
        return f"the file {error.filename} already exists (use --force to replace it)"
    return f"{error.strerror or error} ({error.filename})" if error.filename else str(error)


def _write_atomic(destination: Path, data: bytes, *, force: bool) -> None:
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".patchwork-", suffix=".tmp", dir=destination.parent
    )
    temporary = Path(temporary_name)
    placeholder = False
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if not force:
            # Réserve la destination de façon exclusive : n'écrase jamais un fichier apparu
            # entre la vérification initiale et maintenant.
            os.close(os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o666))
            placeholder = True
        os.replace(temporary, destination)
        placeholder = False
    except BaseException:
        if placeholder:
            with contextlib.suppress(OSError):
                destination.unlink()
        with contextlib.suppress(OSError):
            temporary.unlink()
        raise
