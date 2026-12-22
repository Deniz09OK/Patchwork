"""Validation de la base de remédiation : ``python -m patchwork.remediation.validate [dossier]``.

Codes de sortie : 0 base valide (des avertissements restent possibles), 1 base invalide, 2 usage.
"""

import argparse
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from patchwork.cve.correlate import mapped_components
from patchwork.remediation.loader import KnowledgeFileError, default_knowledge_root, load_entry_file
from patchwork.remediation.schema import (
    KIND_DIRECTORIES,
    ComponentEntry,
    CVEEntry,
    KnowledgeEntry,
)

STALE_AFTER_DAYS = 365


@dataclass(frozen=True, slots=True)
class Issue:
    path: str
    message: str


@dataclass(frozen=True, slots=True)
class LoadedEntry:
    path: str
    entry: KnowledgeEntry


@dataclass(frozen=True, slots=True)
class ValidationResult:
    entries: tuple[LoadedEntry, ...]
    errors: tuple[Issue, ...]
    warnings: tuple[Issue, ...]

    @property
    def valid(self) -> bool:
        return not self.errors


def validate_knowledge_base(
    root: Path,
    *,
    today: date,
    max_age_days: int = STALE_AFTER_DAYS,
    known_components: frozenset[str] | None = None,
) -> ValidationResult:
    """Valide tous les fichiers de la base ; les résultats sont triés pour rester déterministes."""
    components = mapped_components() if known_components is None else known_components
    errors: list[Issue] = []
    warnings: list[Issue] = []
    entries: list[LoadedEntry] = []
    if not root.is_dir():
        return ValidationResult((), (Issue(root.as_posix(), "directory not found"),), ())

    for file in sorted(path for path in root.rglob("*") if path.is_file() or path.is_symlink()):
        relative = file.relative_to(root).as_posix()
        if file.suffix == ".yml":
            errors.append(Issue(relative, "the extension must be .yaml"))
            continue
        if file.suffix != ".yaml":
            continue  # README, .gitkeep... : ignorés
        parts = file.relative_to(root).parts
        if len(parts) != 2 or parts[0] not in KIND_DIRECTORIES.values():
            expected = ", ".join(sorted(KIND_DIRECTORIES.values()))
            errors.append(Issue(relative, f"unexpected location: allowed directories: {expected}"))
            continue
        try:
            entry = load_entry_file(file)
        except KnowledgeFileError as error:
            errors.extend(Issue(relative, message) for message in error.messages)
            continue
        problems = _entry_problems(entry, parts, components, today)
        errors.extend(Issue(relative, message) for message in problems)
        age = (today - entry.last_reviewed).days
        if age > max_age_days:
            warnings.append(
                Issue(
                    relative,
                    f"entry not reviewed for {age} days "
                    f"(last review: {entry.last_reviewed.isoformat()})",
                )
            )
        entries.append(LoadedEntry(relative, entry))

    errors.extend(_duplicate_ids(entries))
    # Seules les entrées sans aucun problème sont exposées : la base est tout ou rien.
    rejected = {issue.path for issue in errors}
    return ValidationResult(
        tuple(
            sorted(
                (item for item in entries if item.path not in rejected), key=lambda item: item.path
            )
        ),
        tuple(sorted(errors, key=lambda issue: (issue.path, issue.message))),
        tuple(sorted(warnings, key=lambda issue: (issue.path, issue.message))),
    )


def _entry_problems(
    entry: KnowledgeEntry,
    parts: tuple[str, ...],
    components: frozenset[str],
    today: date,
) -> list[str]:
    problems: list[str] = []
    directory, filename = parts
    if KIND_DIRECTORIES[entry.kind] != directory:
        problems.append(
            f'an entry of type "{entry.kind}" must be in the directory '
            f"{KIND_DIRECTORIES[entry.kind]}/"
        )
    if filename != f"{entry.id.lower()}.yaml":
        problems.append(f"the file must be named {entry.id.lower()}.yaml")
    if entry.last_reviewed > today:
        problems.append(f"last_reviewed is in the future ({entry.last_reviewed.isoformat()})")
    if isinstance(entry, ComponentEntry) and entry.component not in components:
        problems.append(_unknown_component(entry.component, components))
    if isinstance(entry, CVEEntry):
        problems.extend(
            _unknown_component(fixed.component, components)
            for fixed in entry.fixed_in
            if fixed.component not in components
        )
    return problems


def _unknown_component(name: str, components: frozenset[str]) -> str:
    correlable = ", ".join(sorted(components))
    return f"unknown component: {name!r} (components that can be correlated: {correlable})"


def _duplicate_ids(entries: list[LoadedEntry]) -> list[Issue]:
    first_seen: dict[str, str] = {}
    issues: list[Issue] = []
    for item in sorted(entries, key=lambda loaded: loaded.path):
        identifier = item.entry.id.lower()
        if identifier in first_seen:
            issues.append(
                Issue(
                    item.path,
                    f"identifier {item.entry.id!r} already used by {first_seen[identifier]}",
                )
            )
        else:
            first_seen[identifier] = item.path
    return issues


def main(argv: Sequence[str] | None = None, *, today: date | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m patchwork.remediation.validate",
        description="Validate the remediation knowledge base (YAML files).",
    )
    parser.add_argument(
        "root",
        nargs="?",
        type=Path,
        default=None,
        help="knowledge base directory (default: the one of the package or of the repository)",
    )
    parser.add_argument(
        "--max-age-days",
        type=int,
        default=STALE_AFTER_DAYS,
        help="age beyond which an entry that was not reviewed is reported "
        f"(default: {STALE_AFTER_DAYS})",
    )
    arguments = parser.parse_args(argv)
    root = default_knowledge_root() if arguments.root is None else arguments.root
    result = validate_knowledge_base(
        root,
        today=date.today() if today is None else today,
        max_age_days=arguments.max_age_days,
    )
    for warning in result.warnings:
        print(f"Warning: {warning.path}: {warning.message}", file=sys.stderr)
    for error in result.errors:
        print(f"Error: {error.path}: {error.message}", file=sys.stderr)
    if not result.valid:
        print(
            f"Invalid remediation knowledge base: {len(result.errors)} error(s).",
            file=sys.stderr,
        )
        return 1
    print(f"Valid remediation knowledge base: {len(result.entries)} entry(ies).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
