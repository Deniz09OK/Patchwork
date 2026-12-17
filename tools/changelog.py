"""Entrée automatique du journal des modifications, sans dépendance externe.

Utilisé par le workflow ``.github/workflows/changelog.yml`` et testé hors ligne. Le script ne fait
aucun accès réseau et ne touche pas à Git : il lit des fichiers et écrit CHANGELOG.md.

    python tools/changelog.py decide --message M --parents 1 --before B --after A [--output O]
    python tools/changelog.py apply --message M --changelog CHANGELOG.md
    python tools/changelog.py verify --old OLD --new NEW --names NOMS
    python tools/changelog.py commit-message --sha 1a2b3c4

``decide`` analyse le titre du commit de tête (une PR fusionnée en squash) et choisit : ajouter une
entrée (``add``), ne rien faire (``skip``) ou avertir d'un titre non conforme (``warn``). ``apply``
insère l'entrée sous « Non publié ». ``verify`` contrôle le résultat avant le commit. Le texte d'un
titre n'est jamais recopié dans les messages ni dans les sorties du workflow, seulement dans
l'entrée du journal, sur une seule ligne et sans caractère de contrôle.
"""

import argparse
import re
import sys
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

UNRELEASED = "## [Non publié]"
# Ordre des sous-sections dans le fichier ; une sous-section inconnue passe après les connues.
ORDER = ("Ajouté", "Modifié", "Corrigé")
KINDS = {"feat": "Ajouté", "fix": "Corrigé", "refactor": "Modifié", "perf": "Modifié"}
IGNORED = frozenset({"docs", "test", "ci", "chore", "style", "build"})
BREAKING_PREFIX = "**Rupture** : "
CHANGELOG_FILE = "CHANGELOG.md"
MAX_ATTEMPTS = 3

_TITLE = re.compile(
    r"(?P<type>[a-z]+)(?:\((?P<scope>[^()\s][^()]*)\))?(?P<bang>!)?: (?P<description>\S.*)"
)
_BREAKING_FOOTER = re.compile(r"^BREAKING[ -]CHANGE: \S", re.MULTILINE)
_NOT_CONVENTIONAL = "Le titre n'est pas au format Conventional Commits : aucune entrée."
_OWN_COMMIT = re.compile(r"(docs\(changelog\)|chore\(release\))!?:")
_HEADING = re.compile(r"^## \[Non publié\]", re.MULTILINE)
_SECTION = re.compile(r"^## \[", re.MULTILINE)
_SHORT_SHA = re.compile(r"[0-9a-f]{7,40}", re.ASCII)


class ChangelogError(Exception):
    """Garde-fou ou entrée invalide : le message est destiné à l'utilisateur."""


@dataclass(frozen=True)
class Decision:
    action: str  # add, skip ou warn
    reason: str  # texte fixe : jamais une partie du titre
    section: str = ""
    entry: str = ""


# --- Analyse du titre ---


def _clean(text: str) -> str:
    """Retire les caractères de contrôle ; le texte reste sur une seule ligne."""
    return "".join(char for char in text if unicodedata.category(char) != "Cc").strip()


def _entry(message: str) -> Decision:
    """Décision tirée du seul message : type du commit, rupture, texte de l'entrée."""
    lines = message.splitlines()  # coupe aussi sur \r, \x0b, \x1c-\x1e, \x85,   et
    match = _TITLE.fullmatch(lines[0]) if lines else None
    description = _clean(match["description"]) if match else ""
    if match is None or not description:
        return Decision("warn", _NOT_CONVENTIONAL)
    kind = match["type"]
    if kind in IGNORED:
        return Decision("skip", "Type de commit sans entrée de journal.")
    if kind not in KINDS:
        return Decision("warn", _NOT_CONVENTIONAL)
    breaking = (
        match["bang"] is not None or _BREAKING_FOOTER.search("\n".join(lines[1:])) is not None
    )
    section = "Modifié" if breaking else KINDS[kind]
    text = description[0].upper() + description[1:]
    entry = f"- {BREAKING_PREFIX if breaking else ''}{text}"
    return Decision("add", f"Entrée ajoutée dans « {section} ».", section, entry)


# --- Section « Non publié » ---


def _newline(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def _locate(text: str) -> tuple[int, int]:
    """Début (après le titre) et fin de la section « Non publié »."""
    heading = _HEADING.search(text)
    if heading is None:
        raise ChangelogError(f"Section « {UNRELEASED} » introuvable dans CHANGELOG.md.")
    following = _SECTION.search(text, heading.end())
    return heading.end(), following.start() if following else len(text)


def unreleased(text: str) -> str | None:
    if _HEADING.search(text) is None:
        return None
    start, end = _locate(text)
    return text[start:end]


def _rank(name: str) -> int:
    return ORDER.index(name) if name in ORDER else len(ORDER)


def add_entry(changelog: str, section: str, entry: str) -> str:
    """Insère une ligne d'entrée dans la sous-section, sans rien toucher hors de « Non publié »."""
    if section not in ORDER:
        raise ChangelogError(f"Sous-section inconnue : {section!r}.")
    start, end = _locate(changelog)
    newline = _newline(changelog)
    lines = changelog[start:end].split(newline)
    if entry in lines:
        return changelog  # déjà présente : une reprise n'ajoute rien
    headings = [(i, line[4:].strip()) for i, line in enumerate(lines) if line.startswith("### ")]
    present = next((i for i, name in headings if name == section), None)
    if present is not None:
        stop = next((i for i, _ in headings if i > present), len(lines))
        last = max(i for i in range(present, stop) if lines[i].strip())
        if last == present:
            lines[present + 1 : present + 1] = ["", entry]
        else:
            lines.insert(last + 1, entry)
    else:
        later = next((i for i, name in headings if _rank(name) > _rank(section)), None)
        if later is not None:
            lines[later:later] = [f"### {section}", "", entry, ""]
        else:
            last = max((i for i, line in enumerate(lines) if i > 0 and line.strip()), default=0)
            lines[last + 1 : last + 1] = ["", f"### {section}", "", entry]
    return changelog[:start] + newline.join(lines) + changelog[end:]


def decide(message: str, parents: int, before: str, after: str) -> Decision:
    """Choisit l'action pour le commit de tête ; ``before`` et ``after`` sont ses deux journaux."""
    subject = (message.splitlines() or [""])[0]
    if parents > 1 or subject.startswith("Merge "):
        return Decision("skip", "Commit de fusion : aucune entrée.")
    if _OWN_COMMIT.match(subject):
        return Decision("skip", "Commit du journal ou d'une release : aucune entrée.")
    decision = _entry(message)
    if decision.action != "add":
        return decision
    if unreleased(before) != unreleased(after):
        return Decision("skip", "La PR a déjà modifié la section « Non publié » : aucune entrée.")
    return decision


# --- Garde-fous avant commit ---


def _added(old: list[str], new: list[str]) -> list[str]:
    """Lignes ajoutées si ``old`` est une sous-suite de ``new`` ; erreur sinon."""
    kept = 0
    added: list[str] = []
    for line in new:
        if kept < len(old) and line == old[kept]:
            kept += 1
        else:
            added.append(line)
    if kept != len(old):
        raise ChangelogError("Une ligne de « Non publié » a été supprimée ou modifiée.")
    return added


def verify(old: str, new: str, names: Sequence[str]) -> None:
    """Refuse tout résultat autre qu'une entrée (et son en-tête) ajoutée sous « Non publié »."""
    if {name.strip() for name in names if name.strip()} != {CHANGELOG_FILE}:
        raise ChangelogError(f"Seul {CHANGELOG_FILE} doit être modifié.")
    old_start, old_end = _locate(old)
    new_start, new_end = _locate(new)
    if old[:old_start] != new[:new_start] or old[old_end:] != new[new_end:]:
        raise ChangelogError("Une modification touche le fichier hors de « Non publié ».")
    newline = _newline(old)
    added = _added(old[old_start:old_end].split(newline), new[new_start:new_end].split(newline))
    filled = [line for line in added if line.strip()]
    blanks = len(added) - len(filled)
    entry = len(filled) == 1 and filled[0].startswith("- ")
    with_heading = len(filled) == 2 and filled[0].startswith("### ") and filled[1].startswith("- ")
    if not (entry or with_heading) or blanks > 2:
        raise ChangelogError(
            "Il faut une seule entrée ajoutée, plus éventuellement l'en-tête de sous-section."
        )


def commit_message(short_sha: str) -> str:
    if _SHORT_SHA.fullmatch(short_sha) is None:
        raise ChangelogError(f"Identifiant de commit invalide : {short_sha!r}.")
    return f"docs(changelog): consigne {short_sha}"


# --- Ligne de commande ---


def _read(path: Path) -> str:
    return path.read_bytes().decode("utf-8", errors="replace")


def run(arguments: Sequence[str]) -> str:
    parser = argparse.ArgumentParser(prog="changelog.py", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    decide_command = commands.add_parser("decide")
    decide_command.add_argument("--message", type=Path, required=True)
    decide_command.add_argument("--parents", type=int, required=True)
    decide_command.add_argument("--before", type=Path, required=True)
    decide_command.add_argument("--after", type=Path, required=True)
    decide_command.add_argument("--output", type=Path)
    apply_command = commands.add_parser("apply")
    apply_command.add_argument("--message", type=Path, required=True)
    apply_command.add_argument("--changelog", type=Path, default=Path(CHANGELOG_FILE))
    verify_command = commands.add_parser("verify")
    verify_command.add_argument("--old", type=Path, required=True)
    verify_command.add_argument("--new", type=Path, required=True)
    verify_command.add_argument("--names", type=Path, required=True)
    message_command = commands.add_parser("commit-message")
    message_command.add_argument("--sha", required=True)
    options = parser.parse_args(arguments)

    if options.command == "commit-message":
        return commit_message(options.sha)
    if options.command == "verify":
        verify(_read(options.old), _read(options.new), _read(options.names).splitlines())
        return "Le journal ne contient que l'entrée attendue."
    if options.command == "apply":
        decision = _entry(_read(options.message))
        if decision.action != "add":
            raise ChangelogError("Ce message ne donne pas d'entrée de journal.")
        text = _read(options.changelog)
        options.changelog.write_bytes(add_entry(text, decision.section, decision.entry).encode())
        return f"Entrée ajoutée dans « {decision.section} »."
    result = decide(
        _read(options.message), options.parents, _read(options.before), _read(options.after)
    )
    if options.output is not None:
        with options.output.open("a", encoding="utf-8", newline="\n") as output:
            output.write(f"action={result.action}\n")
    lines = [f"Décision : {result.action}. {result.reason}"]
    if result.action == "warn":
        lines.append(f"::warning::{result.reason}")
    if result.entry:
        lines.append(f"Entrée prévue : {result.entry}")
    return "\n".join(lines)


def main(arguments: Sequence[str] | None = None) -> int:
    try:
        print(run(sys.argv[1:] if arguments is None else arguments))
    except ChangelogError as error:
        print(f"Erreur : {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
