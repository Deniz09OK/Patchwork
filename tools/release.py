"""Computation and application of a version: strict Semantic Versioning, no external dependency.

Used by the workflow ``.github/workflows/release.yml`` and tested offline. This script makes no
network access, creates neither a tag nor a release, and only touches Git through what the caller
reads.

    python tools/release.py next --bump minor
    python tools/release.py check-new --version 0.2.0 < refs.txt
    python tools/release.py apply --version 0.2.0 --date 2026-12-05
    python tools/release.py check-lock --version 0.2.0
    python tools/release.py decide --version 0.2.0 --refs refs.txt --prs prs.json
    python tools/release.py assess --version 0.2.0 --branch origin/release/v0.2.0
    python tools/release.py check-tag --version 0.2.0 --refs refs.txt
    python tools/release.py resolve-level --bump auto --ref HEAD [--summary FILE]
    python tools/release.py auto-tag --sha SHA --refs refs.txt
    python tools/release.py release-notes --sha SHA
    < response of actions/permissions/workflow > | python tools/release.py check-pr-capability

``resolve-level`` returns the level to apply: ``patch``, ``minor`` and ``major`` as they are, or
``auto``, computed from the commits after the tag of the current version (see
``docs/versioning.md``). It writes a Markdown summary to ``--summary`` and, with ``--expect-level``
and ``--expect-version``, refuses any difference with the plan.

``auto-tag`` decides on the tag of a commit pushed to main (``skip`` if the tag exists, ``create``
for a valid promotion, an error otherwise); the version comes from ``pyproject.toml`` of this
commit.

``release-notes`` prints the text of the GitHub release: the changelog section of the version that
this commit publishes, with the wrapped lines of each entry joined.

``decide`` chooses between creating the branch and the PR, only opening the PR of a conforming
branch that is already pushed, or doing nothing; it never changes an existing branch. It reads Git
(the ``origin/...`` references must exist) but contacts no server.
"""

import argparse
import json
import re
import string
import subprocess
import sys
import tomllib
import unicodedata
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import NamedTuple

LEVELS = ("major", "minor", "patch")
# MAJEUR.MINEUR.CORRECTIF uniquement : pas de préfixe « v », de pré-version, de métadonnées
# de build, de zéro non significatif ni de chiffres non ASCII.
_SEMVER = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", re.ASCII)
UNRELEASED = "## [Unreleased]"
_SECTION = re.compile(r"^## \[", re.MULTILINE)
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", re.ASCII)
# Two spaces continue the line above, unless it is blank or they start a nested list.
_WRAPPED_LINE = re.compile(r"(?<=\S)\n {2}(?=\S)(?![-*+] |1[.)] )")
_CODE_BLOCK = re.compile(r"^ *(?:```|~~~)", re.MULTILINE)


class ReleaseError(Exception):
    """Calcul ou garde-fou invalide : le message est destiné à l'utilisateur."""


def parse_version(text: object) -> tuple[int, int, int]:
    if not isinstance(text, str) or _SEMVER.fullmatch(text) is None:
        raise ReleaseError(f"Invalid version: {text!r} (expected format: MAJOR.MINOR.PATCH).")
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
    raise ReleaseError(f"Invalid level: {level!r} (expected: {', '.join(LEVELS)}).")


def read_project_version(pyproject_text: str) -> str:
    try:
        version = tomllib.loads(pyproject_text)["project"]["version"]
    except (tomllib.TOMLDecodeError, KeyError, TypeError) as error:
        raise ReleaseError("Version not found in the [project] table of pyproject.toml.") from error
    parse_version(version)
    return str(version)


_DISTRIBUTION_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")


def read_project_name(pyproject_text: str) -> str:
    """Nom de la distribution (``[project].name``), normalisé comme dans ``uv.lock`` (PEP 503).

    C'est le nom que ``uv lock`` écrit dans ``[[package]]`` : il n'est jamais codé en dur ici.
    """
    try:
        name = tomllib.loads(pyproject_text)["project"]["name"]
    except (tomllib.TOMLDecodeError, KeyError, TypeError) as error:
        raise ReleaseError("Name not found in the [project] table of pyproject.toml.") from error
    if not isinstance(name, str) or not _DISTRIBUTION_NAME.fullmatch(name):
        raise ReleaseError("Invalid name in the [project] table of pyproject.toml.")
    return re.sub(r"[-_.]+", "-", name).lower()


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
                raise ReleaseError("The version written in pyproject.toml could not be verified.")
            return result
    raise ReleaseError('"version" line not found in the [project] table of pyproject.toml.')


def changelog_versions(changelog: str) -> set[str]:
    return set(re.findall(r"^## \[([0-9][^\]]*)\]", changelog, re.MULTILINE))


def update_changelog(changelog: str, new_version: str, today: date) -> str:
    """Publie la section « Unreleased » sous la nouvelle version et en rouvre une vide."""
    parse_version(new_version)
    if new_version in changelog_versions(changelog):
        raise ReleaseError(f"The changelog already contains version {new_version}.")
    start = changelog.find(UNRELEASED)
    if start < 0:
        raise ReleaseError(f'Section "{UNRELEASED}" not found in CHANGELOG.md.')
    body_start = start + len(UNRELEASED)
    following = _SECTION.search(changelog, body_start)
    body_end = following.start() if following else len(changelog)
    body = changelog[body_start:body_end]
    if not re.search(r"^\s*[-*] \S", body, re.MULTILINE):
        raise ReleaseError('No entry in "Unreleased": nothing to publish.')
    heading = f"## [{new_version}] - {today.isoformat()}"
    published = f"{UNRELEASED}\n\n{heading}{body.rstrip()}\n\n"
    return changelog[:start] + published + changelog[body_end:].lstrip("\n")


def release_notes(changelog: str, version: str) -> str:
    """The section of ``version``, without its heading, as the text of its GitHub release.

    The changelog wraps its lines and a release page shows every line break, so the lines of an
    entry are joined. A section with a code block is left as it is.
    """
    parse_version(version)
    heading = re.search(rf"^## \[{re.escape(version)}\].*$", changelog, re.MULTILINE)
    if heading is None:
        raise ReleaseError(f"CHANGELOG.md has no section for version {version}.")
    following = _SECTION.search(changelog, heading.end())
    section = changelog[heading.end() : following.start() if following else None].strip()
    if not section:
        raise ReleaseError(f"The section of version {version} is empty in CHANGELOG.md.")
    return section if _CODE_BLOCK.search(section) else _WRAPPED_LINE.sub(" ", section)


def ensure_new(version: str, refs: Iterable[str], changelog: str) -> None:
    """Refuse une version dont la branche de release, le tag ou la section existent déjà."""
    parse_version(version)
    wanted = {f"refs/heads/release/v{version}", f"refs/tags/v{version}"}
    for line in refs:
        reference = line.split()[-1] if line.split() else ""
        if reference in wanted:
            raise ReleaseError(f"Version {version} already exists ({reference}).")
    if version in changelog_versions(changelog):
        raise ReleaseError(f"Version {version} is already in CHANGELOG.md.")


def lock_version(lock_text: str, package: str) -> str:
    """Version de ``package`` dans uv.lock ; le nom vient de ``read_project_name``."""
    packages = tomllib.loads(lock_text).get("package", [])
    versions = [item["version"] for item in packages if item.get("name") == package]
    if len(versions) != 1:
        raise ReleaseError(f"Package {package} is missing from the lock file.")
    return str(versions[0])


def set_lock_version(lock_text: str, new_version: str, package: str) -> str:
    """Remplace la ligne ``version`` du paquet du projet dans uv.lock, et elle seule."""
    parse_version(new_version)
    lines = lock_text.splitlines(keepends=True)
    in_package = False
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped == "[[package]]":
            in_package = False
        elif stripped == f'name = "{package}"':
            in_package = True
        elif in_package and re.fullmatch(r'version = "[^"\n]*"', stripped):
            ending = line[len(line.rstrip("\r\n")) :]
            lines[index] = f'version = "{new_version}"{ending}'
            result = "".join(lines)
            if lock_version(result, package) != new_version:
                raise ReleaseError("The version written in uv.lock could not be verified.")
            return result
    raise ReleaseError(f"Package {package} is missing from the lock file.")


# --- Reprise d'une exécution interrompue ---

RELEASE_FILES = frozenset({"CHANGELOG.md", "pyproject.toml", "uv.lock"})
CREATE_BRANCH_AND_PR = "create-branch-and-pr"
OPEN_PR = "open-pr"
NOTHING_TO_DO = "nothing-to-do"
SETTING_PATH = "Settings > Actions > General > Workflow permissions"


def _git(arguments: Sequence[str], cwd: Path | None) -> str:
    try:
        completed = subprocess.run(  # noqa: S603
            ["git", *arguments],  # noqa: S607
            cwd=cwd,
            capture_output=True,
            check=False,
        )
    except OSError as error:
        raise ReleaseError("Git was not found.") from error
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", errors="replace").strip().splitlines()
        raise ReleaseError(f"Git command failed ({arguments[0]}): {detail[-1] if detail else ''}")
    return completed.stdout.decode("utf-8")


def _file_at(reference: str, path: str, cwd: Path | None) -> str:
    return _git(["show", f"{reference}:{path}"], cwd)


def assess_branch(
    version: str,
    *,
    branch: str,
    base: str = "origin/develop",
    cwd: Path | None = None,
) -> None:
    """Accepte la branche de release seulement si c'est exactement celle que le workflow créerait.

    Elle doit avoir un seul commit de plus que ``base`` (donc partir d'un commit de ``base``), ne
    modifier que pyproject.toml, uv.lock et CHANGELOG.md, et ces trois fichiers doivent être
    octet pour octet ceux que produit le calcul de version à partir du commit parent (la date
    du journal est celle du commit). Sinon : ``ReleaseError`` ; rien n'est jamais modifié.
    """
    parse_version(version)
    ahead = _git(["rev-list", "--count", f"{base}..{branch}"], cwd).strip()
    if ahead != "1":
        raise ReleaseError(
            f"Branch {branch} has {ahead} commit(s) more than {base} (1 expected): "
            "resumption refused."
        )
    parents = _git(["rev-list", "--parents", "-n", "1", branch], cwd).split()[1:]
    if len(parents) != 1:
        raise ReleaseError(
            f"The commit of {branch} does not have a single parent: resumption refused."
        )
    parent = parents[0]  # le décompte ci-dessus garantit qu'il appartient à la base
    changed = set(_git(["diff", "--name-only", parent, branch], cwd).split())
    if changed != RELEASE_FILES:
        raise ReleaseError(
            f"Branch {branch} changes {sorted(changed)} instead of {sorted(RELEASE_FILES)}: "
            "resumption refused."
        )
    current = read_project_version(_file_at(parent, "pyproject.toml", cwd))
    if parse_version(version) <= parse_version(current):
        raise ReleaseError(f"Version {version} is not greater than {current}: resumption refused.")
    day = _git(["log", "-1", "--format=%cs", branch], cwd).strip()
    expected = {
        "pyproject.toml": set_project_version(_file_at(parent, "pyproject.toml", cwd), version),
        "CHANGELOG.md": update_changelog(
            _file_at(parent, "CHANGELOG.md", cwd), version, date.fromisoformat(day)
        ),
        "uv.lock": set_lock_version(
            _file_at(parent, "uv.lock", cwd),
            version,
            read_project_name(_file_at(parent, "pyproject.toml", cwd)),
        ),
    }
    for path, content in expected.items():
        if _file_at(branch, path, cwd) != content:
            raise ReleaseError(
                f"The content of {path} on {branch} differs from the one expected for {version}: "
                "resumption refused, the branch is neither changed nor deleted."
            )


def decide(
    version: str,
    refs: Iterable[str],
    pull_requests: Sequence[dict[str, object]],
    changelog: str,
    verify_branch: Callable[[], None],
) -> str:
    """Choisit l'action de la release ; ne modifie rien et n'écrase aucune branche existante.

    - branche absente et aucune PR : ``create-branch-and-pr`` ;
    - branche conforme (``verify_branch`` ne lève pas) sans PR : ``open-pr`` (reprise) ;
    - branche conforme avec une PR ouverte : ``nothing-to-do`` ;
    - tag existant, version déjà publiée, branche divergente, PR fermée ou fusionnée, PR sans
      branche : ``ReleaseError``.
    """
    parse_version(version)
    branch = f"refs/heads/release/v{version}"
    lines = [line.split()[-1] for line in refs if line.split()]
    if f"refs/tags/v{version}" in lines:
        raise ReleaseError(f"Tag v{version} already exists: version already published.")
    if version in changelog_versions(changelog):
        raise ReleaseError(f"Version {version} is already in CHANGELOG.md.")
    head = f"release/v{version}"
    related = [item for item in pull_requests if item.get("headRefName", head) == head]
    states = {str(item.get("state", "")).upper() for item in related}
    if branch not in lines:
        if related:
            raise ReleaseError(f"A PR exists for {head} but the branch is missing: to be examined.")
        return CREATE_BRANCH_AND_PR
    verify_branch()
    if not related:
        return OPEN_PR
    if states == {"OPEN"}:
        return NOTHING_TO_DO
    raise ReleaseError(
        f"A closed or merged PR already exists for {head}: resumption refused, to be examined."
    )


def pr_capability(payload: str) -> tuple[str, str]:
    """Interprète la réponse de ``GET /repos/{dépôt}/actions/permissions/workflow``.

    Renvoie ``(verdict, message)`` : ``allowed``, ``denied`` ou ``unknown``. Seul ``denied``
    est un refus certain. ``allowed`` ne garantit pas la création de la PR (une règle
    d'organisation ou de branche peut encore la refuser) ; ``unknown`` signifie que le réglage n'a
    pas pu être lu (le jeton d'un workflow n'a pas le droit d'administration nécessaire).
    """
    try:
        value = json.loads(payload).get("can_approve_pull_request_reviews")
    except (json.JSONDecodeError, AttributeError):
        value = None
    if value is False:
        return "denied", (
            'GitHub Actions is not allowed to create PRs: enable "Allow GitHub Actions to create '
            f'and approve pull requests" ({SETTING_PATH}), then run the workflow again. No branch '
            "was pushed."
        )
    if value is True:
        return "allowed", (
            "The setting allows GitHub Actions to create PRs. This is not a guarantee: an "
            "organization or branch rule may still refuse the creation."
        )
    return "unknown", (
        "The setting could not be read with the token of the workflow (administration right "
        "required): the ability to create a PR is unknown. If the creation is refused, running "
        "the workflow again resumes the branch already pushed instead of failing."
    )


# --- Tags des versions publiées ---


def tag_name(version: str) -> str:
    parse_version(version)
    return f"v{version}"


def check_tag(version: str, pyproject: str, changelog: str, refs: Iterable[str]) -> str:
    """Autorise un tag ``vX.Y.Z`` seulement si la version publiée correspond exactement.

    Conditions : version valide ; ``pyproject.toml`` (celui de ``main``, lu par l'appelant) porte
    exactement cette version ; ``CHANGELOG.md`` a la section ``## [X.Y.Z]`` ; aucun tag de ce nom
    n'existe. Un tag n'est jamais déplacé, remplacé ni supprimé : s'il existe, c'est un refus.
    """
    name = tag_name(version)
    project = read_project_version(pyproject)
    if project != version:
        raise ReleaseError(
            f"pyproject.toml says {project}, not {version}: the tag must match the version of "
            "main exactly."
        )
    if version not in changelog_versions(changelog):
        raise ReleaseError(f"CHANGELOG.md has no section for version {version}.")
    existing = [line.split()[-1].removesuffix("^{}") for line in refs if line.split()]
    if f"refs/tags/{name}" in existing:
        raise ReleaseError(f"Tag {name} already exists: it is never moved or replaced.")
    return name


# --- Niveau « auto » : classement des commits depuis le tag de la version actuelle ---

AUTO = "auto"
LEVEL_TYPES = {"feat": "minor", "fix": "patch", "perf": "patch", "refactor": "patch"}
_COMMIT_TITLE = re.compile(
    r"(?P<type>[a-z]+)(?:\((?P<scope>[^()\s][^()]*)\))?(?P<bang>!)?: (?P<description>\S.*)"
)
_BREAKING_FOOTER = re.compile(r"^BREAKING[ -]CHANGE: \S", re.MULTILINE)
_WORKFLOW_COMMIT = re.compile(r"(docs\(changelog\)|chore\(release\))!?:")
_FULL_SHA = re.compile(r"[0-9a-f]{40}", re.ASCII)
_MAX_TITLE = 100
_LABELS = {"breaking": "breaking change", "minor": "minor", "patch": "patch", "ignored": "ignored"}
_REFUSE_BREAKING = (
    'A breaking change is present and the major version is 1 or higher: "auto" never chooses '
    "major, choose major explicitly."
)
_REFUSE_EMPTY = (
    "Nothing to publish: no feat, fix, perf, refactor or breaking change commit since the "
    "starting tag."
)


class CommitInfo(NamedTuple):
    sha: str
    parents: int
    message: str


class Row(NamedTuple):
    sha: str
    title: str
    kind: str  # breaking, minor, patch ou ignored
    reason: str


@dataclass(frozen=True)
class AutoReport:
    level: str | None
    version: str | None
    refusal: str | None
    rows: list[Row]


class LevelRefused(ReleaseError):
    """« auto » refuse de choisir un niveau ; ``summary`` garde le tableau des commits."""

    def __init__(self, message: str, summary: str) -> None:
        super().__init__(message)
        self.summary = summary


def classify(message: str, parents: int = 1) -> tuple[str, str]:
    """Classe un commit d'après sa première ligne et ses pieds ``BREAKING CHANGE:``.

    Retourne ``(genre, raison)`` : ``breaking``, ``minor``, ``patch`` ou ``ignored``. Un ``feat``
    ou un ``BREAKING CHANGE`` au milieu d'une phrase du corps ne compte pas.
    """
    lines = message.splitlines()
    subject = lines[0] if lines else ""
    if parents > 1 or subject.startswith("Merge "):
        return "ignored", "merge commit"
    if _WORKFLOW_COMMIT.match(subject):
        return "ignored", "changelog or release commit"
    match = _COMMIT_TITLE.fullmatch(subject)
    if match is None:
        return "ignored", "title not conforming to Conventional Commits"
    if match["bang"] is not None or _BREAKING_FOOTER.search("\n".join(lines[1:])):
        return "breaking", "breaking change"
    if match["type"] in LEVEL_TYPES:
        return LEVEL_TYPES[match["type"]], ""
    return "ignored", "type without a level"


def auto_report(commits: Sequence[CommitInfo], current: str) -> AutoReport:
    """Niveau le plus haut ; refus si rien n'est publiable ou si une rupture suit la version 1.0."""
    major = parse_version(current)[0]
    rows = []
    for item in commits:
        kind, reason = classify(item.message, item.parents)
        lines = item.message.splitlines()
        rows.append(Row(item.sha, lines[0] if lines else "", kind, reason))
    kinds = {row.kind for row in rows}
    refusal = None
    level = None
    if "breaking" in kinds and major >= 1:
        refusal = _REFUSE_BREAKING
    elif "breaking" in kinds or "minor" in kinds:
        level = "minor"
    elif "patch" in kinds:
        level = "patch"
    else:
        refusal = _REFUSE_EMPTY
    version = bump(current, level) if level is not None else None
    return AutoReport(level, version, refusal, rows)


def parse_git_log(output: str) -> list[CommitInfo]:
    """Lit ``git log -z --format='%H %P%n%B'`` : un enregistrement par commit, séparés par NUL."""
    commits = []
    for record in output.split("\0"):
        head, _, body = record.lstrip("\n").partition("\n")
        parts = head.split()
        if parts:
            commits.append(CommitInfo(parts[0], len(parts) - 1, body))
    return commits


def read_commits(tag: str, ref: str, cwd: Path | None = None) -> list[CommitInfo]:
    """Commits de ``ref`` absents du tag (``git log tag..ref``), du plus récent au plus ancien."""
    if ref.startswith("-"):
        raise ReleaseError(f"Invalid reference: {ref!r}.")
    try:
        _git(["rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}"], cwd)
    except ReleaseError as error:
        raise ReleaseError(
            f"Tag {tag} does not exist: choose the level by hand (patch, minor or major)."
        ) from error
    return parse_git_log(_git(["log", "-z", "--format=%H %P%n%B", f"refs/tags/{tag}..{ref}"], cwd))


def _escape(text: str) -> str:
    """Texte non fiable pour une cellule de tableau : une ligne, sans ponctuation active."""
    clean = "".join(char for char in text if unicodedata.category(char) != "Cc").strip()
    if len(clean) > _MAX_TITLE:
        clean = clean[:_MAX_TITLE] + "…"
    return "".join("\\" + char if char in string.punctuation else char for char in clean)


def render_summary(report: AutoReport, tag: str) -> str:
    """Résumé Markdown : tag de départ, niveau, version et un classement par commit."""
    lines = [
        '## "auto" level',
        "",
        f"- Starting tag: `{tag_name(tag.removeprefix('v'))}`",
        f"- Computed level: {report.level or 'refused'}",
    ]
    if report.version is not None:
        lines.append(f"- New version: {report.version}")
    if report.refusal is not None:
        lines.append(f"- Refusal: {report.refusal}")
    lines += ["", "| Commit | Title | Classification |", "|---|---|---|"]
    for row in report.rows:
        sha = row.sha[:7] if _FULL_SHA.fullmatch(row.sha) else "0000000"
        lines.append(f"| {sha} | {_escape(row.title) or '(empty)'} | {_LABELS[row.kind]} |")
    return "\n".join(lines) + "\n"


def resolve_level(
    level: str, ref: str, pyproject: str, cwd: Path | None = None
) -> tuple[str, str | None]:
    """Niveau à appliquer : un niveau manuel tel quel, ou « auto » calculé depuis le tag."""
    if level in LEVELS:
        return level, None
    if level != AUTO:
        raise ReleaseError(f"Invalid level: {level!r} (expected: auto, {', '.join(LEVELS)}).")
    current = read_project_version(pyproject)
    tag = tag_name(current)
    report = auto_report(read_commits(tag, ref, cwd), current)
    summary = render_summary(report, tag)
    if report.level is None:
        raise LevelRefused(str(report.refusal), summary)
    return report.level, summary


def _check_sha(sha: str) -> None:
    if _FULL_SHA.fullmatch(sha) is None:
        raise ReleaseError("Invalid commit: the identifier must have 40 hexadecimal characters.")


def _is_ancestor(ancestor: str, descendant: str, cwd: Path | None) -> bool:
    """``git merge-base --is-ancestor`` : vrai, faux, ou erreur si une référence est inconnue."""
    try:
        completed = subprocess.run(  # noqa: S603
            ["git", "merge-base", "--is-ancestor", ancestor, descendant],  # noqa: S607
            cwd=cwd,
            capture_output=True,
            check=False,
        )
    except OSError as error:
        raise ReleaseError("Git was not found.") from error
    if completed.returncode not in (0, 1):
        raise ReleaseError(f"Unknown Git reference: {ancestor} or {descendant}.")
    return completed.returncode == 0


def auto_tag(
    sha: str,
    refs: Iterable[str],
    cwd: Path | None = None,
    *,
    main: str = "origin/main",
    develop: str = "origin/develop",
) -> tuple[str, str]:
    """Décide du tag d'un commit poussé sur main : ``("skip", tag)`` ou ``("create", tag)``.

    La version est lue dans ``pyproject.toml`` du commit ``sha`` lui-même. Si le tag existe déjà,
    il n'y a rien à faire. Sinon : mêmes garde-fous que ``check_tag``, et le commit doit être une
    promotion (merge commit à deux parents dont le second est contenu dans ``develop``) encore
    contenue dans ``main``. Toute autre situation est une erreur : aucun tag n'est créé.
    """
    _check_sha(sha)
    refs = list(refs)
    pyproject = _git(["show", f"{sha}:pyproject.toml"], cwd)
    version = read_project_version(pyproject)
    name = tag_name(version)
    if f"refs/tags/{name}" in [
        line.split()[-1].removesuffix("^{}") for line in refs if line.split()
    ]:
        return "skip", name
    check_tag(version, pyproject, _git(["show", f"{sha}:CHANGELOG.md"], cwd), refs)
    parents = _git(["rev-list", "--parents", "-n", "1", sha], cwd).split()[1:]
    if len(parents) != 2:
        raise ReleaseError(
            "The pushed commit is not a promotion: 2 parents expected, "
            f"{len(parents)} found. "
            f"No {name} tag is created."
        )
    if not _is_ancestor(parents[1], develop, cwd):
        raise ReleaseError(
            f"The second parent of the pushed commit is not contained in {develop}: it is not "
            f"a promotion from develop. No {name} tag is created."
        )
    if not _is_ancestor(sha, main, cwd):
        raise ReleaseError(
            f"The pushed commit is no longer contained in {main}: no {name} tag is created."
        )
    return "create", name


def commit_notes(sha: str, cwd: Path | None = None) -> str:
    """The notes of the version that ``sha`` publishes, read in this commit and nowhere else."""
    _check_sha(sha)
    version = read_project_version(_file_at(sha, "pyproject.toml", cwd))
    return release_notes(_file_at(sha, "CHANGELOG.md", cwd), version)


def _read(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


def _write(path: Path, text: str) -> None:
    path.write_bytes(text.encode("utf-8"))  # sans conversion de fin de ligne


def _resolve_command(options: argparse.Namespace) -> str:
    pyproject = _read(options.pyproject)
    try:
        level, summary = resolve_level(options.bump, options.ref, pyproject)
    except LevelRefused as refusal:
        if options.summary is not None:
            _write(options.summary, refusal.summary)
        raise
    if summary is not None and options.summary is not None:
        _write(options.summary, summary)
    version = bump(read_project_version(pyproject), level)
    if (options.expect_level, options.expect_version) != (None, None) and (
        level != options.expect_level or version != options.expect_version
    ):
        raise ReleaseError(
            f"The level or the version changed since the plan (plan: {options.expect_level} "
            f"{options.expect_version}, now: {level} {version}): start the dry run again."
        )
    return level


def run(arguments: Sequence[str], *, stdin: Iterable[str] = ()) -> str:
    parser = argparse.ArgumentParser(prog="release.py", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check-pr-capability")
    auto = commands.add_parser("auto-tag")
    auto.add_argument("--sha", required=True)
    auto.add_argument("--refs", type=Path, required=True)
    auto.add_argument("--main", default="origin/main")
    auto.add_argument("--develop", default="origin/develop")
    notes = commands.add_parser("release-notes")
    notes.add_argument("--sha", required=True)
    resolve = commands.add_parser("resolve-level")
    resolve.add_argument("--bump", required=True)
    resolve.add_argument("--ref", required=True)
    resolve.add_argument("--summary", type=Path)
    resolve.add_argument("--pyproject", type=Path, default=Path("pyproject.toml"))
    resolve.add_argument("--expect-level")
    resolve.add_argument("--expect-version")
    for name in ("next", "check-new", "apply", "check-lock", "decide", "assess", "check-tag"):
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
        if name in {"decide", "check-tag"}:
            command.add_argument("--refs", type=Path, required=True)
        if name == "decide":
            command.add_argument("--prs", type=Path, required=True)
        if name == "assess":
            command.add_argument("--branch", required=True)
            command.add_argument("--base", default="origin/develop")
    options = parser.parse_args(arguments)

    if options.command == "check-pr-capability":
        verdict, message = pr_capability(chr(10).join(stdin))
        if verdict == "denied":
            raise ReleaseError(message)
        return f"{verdict}: {message}"
    if options.command == "resolve-level":
        return _resolve_command(options)
    if options.command == "auto-tag":
        action, name = auto_tag(
            options.sha,
            _read(options.refs).splitlines(),
            main=options.main,
            develop=options.develop,
        )
        return f"{action} {name}"
    if options.command == "release-notes":
        return commit_notes(options.sha)
    if options.command == "next":
        return bump(read_project_version(_read(options.pyproject)), options.bump)
    version = options.version
    parse_version(version)
    if options.command == "check-new":
        ensure_new(version, stdin, _read(options.changelog))
        return f"Version {version} is available."
    if options.command == "check-tag":
        name = check_tag(
            version,
            _read(options.pyproject),
            _read(options.changelog),
            _read(options.refs).splitlines(),
        )
        return name
    if options.command == "assess":
        assess_branch(version, branch=options.branch, base=options.base)
        return f"Branch {options.branch} conforms to release {version}."
    if options.command == "decide":
        try:
            requests = json.loads(_read(options.prs) or "[]")
        except json.JSONDecodeError as error:
            raise ReleaseError("The list of PRs is not valid JSON.") from error
        if not isinstance(requests, list):
            raise ReleaseError("The list of PRs is not valid JSON.")
        return decide(
            version,
            _read(options.refs).splitlines(),
            requests,
            _read(options.changelog),
            lambda: assess_branch(version, branch=f"origin/release/v{version}"),
        )
    if options.command == "check-lock":
        found = lock_version(_read(options.lock), read_project_name(_read(options.pyproject)))
        if found != version:
            raise ReleaseError(f"uv.lock says {found} instead of {version}: run uv lock again.")
        return f"uv.lock is up to date ({version})."
    current = read_project_version(_read(options.pyproject))
    if parse_version(version) <= parse_version(current):
        raise ReleaseError(f"Version {version} must be greater than the current version {current}.")
    if not _DATE.fullmatch(options.date):
        raise ReleaseError(f"Invalid date: {options.date!r} (YYYY-MM-DD).")
    try:
        today = date.fromisoformat(options.date)
    except ValueError as error:
        raise ReleaseError(f"Invalid date: {options.date!r} (YYYY-MM-DD).") from error
    new_changelog = update_changelog(_read(options.changelog), version, today)
    new_pyproject = set_project_version(_read(options.pyproject), version)
    _write(options.changelog, new_changelog)
    _write(options.pyproject, new_pyproject)
    return f"{current} -> {version}"


def main(arguments: Sequence[str] | None = None) -> int:
    chosen = sys.argv[1:] if arguments is None else arguments
    try:
        needs_input = "check-new" in chosen or "check-pr-capability" in chosen
        stdin = sys.stdin.read().splitlines() if needs_input else []
        print(run(chosen, stdin=stdin))
    except ReleaseError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
