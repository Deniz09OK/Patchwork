"""Calcul et application d'une version : Semantic Versioning strict, sans dépendance externe.

Utilisé par le workflow ``.github/workflows/release.yml`` et testé hors ligne. Ce script ne fait
aucun accès réseau, ne crée ni tag ni release, et ne touche à Git que par ce que lit l'appelant.

    python tools/release.py next --bump minor
    python tools/release.py check-new --version 0.2.0 < refs.txt
    python tools/release.py apply --version 0.2.0 --date 2026-12-05
    python tools/release.py check-lock --version 0.2.0
"""

import argparse
import re
import sys
import tomllib
from collections.abc import Iterable, Sequence
from datetime import UTC, date, datetime
from pathlib import Path

LEVELS = ("major", "minor", "patch")
# MAJEUR.MINEUR.CORRECTIF uniquement : pas de préfixe « v », de pré-version, de métadonnées
# de build, de zéro non significatif ni de chiffres non ASCII.
_SEMVER = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", re.ASCII)
UNRELEASED = "## [Non publié]"
_SECTION = re.compile(r"^## \[", re.MULTILINE)
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", re.ASCII)


class ReleaseError(Exception):
    """Calcul ou garde-fou invalide : le message est destiné à l'utilisateur."""


def parse_version(text: object) -> tuple[int, int, int]:
    if not isinstance(text, str) or _SEMVER.fullmatch(text) is None:
        raise ReleaseError(
            f"Version invalide : {text!r} (format attendu : MAJEUR.MINEUR.CORRECTIF)."
        )
    major, minor, patch = (int(part) for part in text.split("."))
    return major, minor, patch


def bump(current: str, level: object) -> str:
    """Version suivante : ``major`` remet le reste à 0, ``minor`` remet le correctif à 0."""
    major, minor, patch = parse_version(current)
    if level == "major":
        return f"{major + 1}.0.0"
    if level == "minor":
        return f"{major}.{minor + 1}.0"
    if level == "patch":
        return f"{major}.{minor}.{patch + 1}"
    raise ReleaseError(f"Niveau invalide : {level!r} (attendu : {', '.join(LEVELS)}).")


def read_project_version(pyproject_text: str) -> str:
    try:
        version = tomllib.loads(pyproject_text)["project"]["version"]
    except (tomllib.TOMLDecodeError, KeyError, TypeError) as error:
        raise ReleaseError(
            "Version introuvable dans la table [project] de pyproject.toml."
        ) from error
    parse_version(version)
    return str(version)


def set_project_version(pyproject_text: str, new_version: str) -> str:
    """Remplace la ligne ``version`` de la table [project], et elle seule."""
    parse_version(new_version)
    lines = pyproject_text.splitlines(keepends=True)
    in_project = False
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("["):
            in_project = stripped == "[project]"
        elif in_project and re.fullmatch(r'version\s*=\s*"[^"\n]*"\s*(#.*)?', stripped):
            ending = line[len(line.rstrip("\r\n")) :]
            lines[index] = f'version = "{new_version}"{ending}'
            result = "".join(lines)
            if read_project_version(result) != new_version:
                raise ReleaseError(
                    "La version écrite dans pyproject.toml n'a pas pu être vérifiée."
                )
            return result
    raise ReleaseError("Ligne « version » introuvable dans la table [project] de pyproject.toml.")


def changelog_versions(changelog: str) -> set[str]:
    return set(re.findall(r"^## \[([0-9][^\]]*)\]", changelog, re.MULTILINE))


def update_changelog(changelog: str, new_version: str, today: date) -> str:
    """Publie la section « Non publié » sous la nouvelle version et en rouvre une vide."""
    parse_version(new_version)
    if new_version in changelog_versions(changelog):
        raise ReleaseError(f"Le journal des modifications contient déjà la version {new_version}.")
    start = changelog.find(UNRELEASED)
    if start < 0:
        raise ReleaseError(f"Section « {UNRELEASED} » introuvable dans CHANGELOG.md.")
    body_start = start + len(UNRELEASED)
    following = _SECTION.search(changelog, body_start)
    body_end = following.start() if following else len(changelog)
    body = changelog[body_start:body_end]
    if not re.search(r"^\s*[-*] \S", body, re.MULTILINE):
        raise ReleaseError("Aucune entrée dans « Non publié » : rien à publier.")
    heading = f"## [{new_version}] - {today.isoformat()}"
    published = f"{UNRELEASED}\n\n{heading}{body.rstrip()}\n\n"
    return changelog[:start] + published + changelog[body_end:].lstrip("\n")


def ensure_new(version: str, refs: Iterable[str], changelog: str) -> None:
    """Refuse une version dont la branche de release, le tag ou la section existent déjà."""
    parse_version(version)
    wanted = {f"refs/heads/release/v{version}", f"refs/tags/v{version}"}
    for line in refs:
        reference = line.split()[-1] if line.split() else ""
        if reference in wanted:
            raise ReleaseError(f"La version {version} existe déjà ({reference}).")
    if version in changelog_versions(changelog):
        raise ReleaseError(f"La version {version} figure déjà dans CHANGELOG.md.")


def lock_version(lock_text: str, package: str = "patchwork") -> str:
    packages = tomllib.loads(lock_text).get("package", [])
    versions = [item["version"] for item in packages if item.get("name") == package]
    if len(versions) != 1:
        raise ReleaseError(f"Le paquet {package} est absent du fichier de verrouillage.")
    return str(versions[0])


def _read(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


def _write(path: Path, text: str) -> None:
    path.write_bytes(text.encode("utf-8"))  # sans conversion de fin de ligne


def run(arguments: Sequence[str], *, stdin: Iterable[str] = ()) -> str:
    parser = argparse.ArgumentParser(prog="release.py", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("next", "check-new", "apply", "check-lock"):
        command = commands.add_parser(name)
        command.add_argument("--pyproject", type=Path, default=Path("pyproject.toml"))
        command.add_argument("--changelog", type=Path, default=Path("CHANGELOG.md"))
        command.add_argument("--lock", type=Path, default=Path("uv.lock"))
        if name == "next":
            command.add_argument("--bump", required=True)
        else:
            command.add_argument("--version", required=True)
        if name == "apply":
            command.add_argument("--date", default=datetime.now(UTC).date().isoformat())
    options = parser.parse_args(arguments)

    if options.command == "next":
        return bump(read_project_version(_read(options.pyproject)), options.bump)
    version = options.version
    parse_version(version)
    if options.command == "check-new":
        ensure_new(version, stdin, _read(options.changelog))
        return f"La version {version} est disponible."
    if options.command == "check-lock":
        found = lock_version(_read(options.lock))
        if found != version:
            raise ReleaseError(f"uv.lock indique {found} au lieu de {version} : relancer uv lock.")
        return f"uv.lock est à jour ({version})."
    current = read_project_version(_read(options.pyproject))
    if parse_version(version) <= parse_version(current):
        raise ReleaseError(
            f"La version {version} doit être supérieure à la version actuelle {current}."
        )
    if not _DATE.fullmatch(options.date):
        raise ReleaseError(f"Date invalide : {options.date!r} (AAAA-MM-JJ).")
    try:
        today = date.fromisoformat(options.date)
    except ValueError as error:
        raise ReleaseError(f"Date invalide : {options.date!r} (AAAA-MM-JJ).") from error
    new_changelog = update_changelog(_read(options.changelog), version, today)
    new_pyproject = set_project_version(_read(options.pyproject), version)
    _write(options.changelog, new_changelog)
    _write(options.pyproject, new_pyproject)
    return f"{current} -> {version}"


def main(arguments: Sequence[str] | None = None) -> int:
    chosen = sys.argv[1:] if arguments is None else arguments
    try:
        stdin = sys.stdin.read().splitlines() if "check-new" in chosen else []
        print(run(chosen, stdin=stdin))
    except ReleaseError as error:
        print(f"Erreur : {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
