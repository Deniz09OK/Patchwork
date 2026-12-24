"""Contrôle des distributions construites par ``uv build``, avant leur publication sur PyPI.

Utilisé par le job « build » de ``.github/workflows/publish.yml`` et testé hors ligne. Ce script
ne lit que des fichiers : aucun accès réseau, aucune dépendance externe, rien n'est modifié.

    python tools/check_dist.py [--dist dist] [--pyproject pyproject.toml] [--tag vX.Y.Z]

Il vérifie, d'après le ``pyproject.toml`` du commit construit :

- qu'il y a exactement une wheel et un sdist, nommés d'après la distribution et sa version ;
- que les métadonnées de la wheel (``Name``, ``Version``) sont celles de ``pyproject.toml`` ;
- que la wheel n'embarque que le paquet ``patchwork`` et que la base de remédiation
  (``patchwork/knowledge/``) y est présente, à l'identique du dossier ``knowledge/`` ;
- que le README affiché sur PyPI n'a aucun lien relatif (il serait cassé sur pypi.org) ;
- que ses liens GitHub (``blob`` et ``tree``) sont épinglés sur le tag « v » + version : la page
  PyPI d'une version est figée, ses liens montrent la documentation de cette version ;
- que ses images ne sont ni relatives ni en ``blob`` ou ``tree`` (une page HTML, pas une image), et
  que celles du dépôt visent le fichier brut (``raw.githubusercontent.com``) au même tag ;
- que le sdist porte le même nom et la même version ;
- avec ``--tag`` (release GitHub) : que le tag de la release vaut « v » + version. Les liens du
  README pointent alors vers ce tag exact, puisque c'est « v » + version.

Sur une PR ou un push sur develop, le tag de la version courante n'existe pas encore : les liens
du README ne mènent nulle part avant la release, c'est normal. Seul le nom de la référence est
contrôlé, jamais l'existence du tag (aucun accès réseau).

Une version publiée sur PyPI ne peut jamais être republiée : ces contrôles ont lieu avant, jamais
après.
"""

import argparse
import re
import sys
import tarfile
import tomllib
import zipfile
from collections.abc import Sequence
from email.message import Message
from email.parser import Parser
from pathlib import Path
from typing import NamedTuple

_LINK = re.compile(r"\]\(([^)\s]+)\)")
_ABSOLUTE = re.compile(r"https?://|mailto:")
# Lien vers un fichier (blob) ou un dossier (tree) d'un dépôt GitHub : le groupe est la référence.
_GITHUB_REF = re.compile(r"https://github\.com/[\w.-]+/[\w.-]+/(?:blob|tree)/([^/\s)#?]+)")
_IMAGE = re.compile(r"!\[[^\]]*\]\(([^)\s]+)\)")
# Image servie telle quelle par GitHub : le groupe est la référence.
_RAW_REF = re.compile(r"https://raw\.githubusercontent\.com/[\w.-]+/[\w.-]+/([^/\s)]+)/")
PACKAGE = "patchwork"  # paquet importable, distinct du nom de la distribution
KNOWLEDGE_IN_WHEEL = f"{PACKAGE}/knowledge/"


class DistError(Exception):
    """Entrée inutilisable (pyproject.toml illisible), distincte d'une distribution non conforme."""


class Result(NamedTuple):
    notes: list[str]
    problems: list[str]


def normalize(name: str) -> str:
    """Nom de distribution normalisé (PEP 503), tel que l'écrivent les métadonnées."""
    return re.sub(r"[-_.]+", "-", name).lower()


def project_identity(pyproject_text: str) -> tuple[str, str]:
    """Nom (normalisé) et version de la distribution, lus dans ``[project]``."""
    try:
        project = tomllib.loads(pyproject_text)["project"]
        name, version = project["name"], project["version"]
    except (tomllib.TOMLDecodeError, KeyError, TypeError) as error:
        raise DistError("Name or version not found in [project] of pyproject.toml.") from error
    if not isinstance(name, str) or not isinstance(version, str):
        raise DistError("The name and the version of [project] must be strings.")
    return normalize(name), version


def relative_links(markdown: str) -> list[str]:
    """Liens qui ne sont ni http(s) ni mailto : sur pypi.org, ils ne mènent nulle part."""
    return [item for item in _LINK.findall(markdown) if not _ABSOLUTE.match(item)]


def github_refs(markdown: str) -> list[str]:
    """Référence (tag ou branche) de chaque lien GitHub ``blob`` ou ``tree``, dans l'ordre."""
    found = (_GITHUB_REF.match(item) for item in _LINK.findall(markdown))
    return [match.group(1) for match in found if match]


def image_problems(markdown: str, ref: str) -> list[str]:
    """Images qui seraient cassées sur pypi.org, ou qui ne sont pas épinglées sur ``ref``."""
    problems = []
    for url in _IMAGE.findall(markdown):
        raw = _RAW_REF.match(url)
        if not re.match(r"https?://", url):
            problems.append(f"relative image: {url}")
        elif _GITHUB_REF.match(url):
            problems.append(f"image pointing to an HTML page of GitHub, not to the raw file: {url}")
        elif raw and raw.group(1) != ref:
            problems.append(f"image pinned to {raw.group(1)} instead of tag {ref}: {url}")
    return problems


def _knowledge_files(folder: Path) -> set[str]:
    return {path.relative_to(folder).as_posix() for path in folder.rglob("*") if path.is_file()}


def _check_metadata(message: Message, name: str, version: str, where: str) -> list[str]:
    problems = []
    if normalize(str(message.get("Name", ""))) != name:
        problems.append(f"{where}: Name is {message.get('Name')!r}, expected {name!r}.")
    if message.get("Version") != version:
        problems.append(f"{where}: Version is {message.get('Version')!r}, expected {version!r}.")
    return problems


def _check_wheel(path: Path, name: str, version: str, knowledge: Path, ref: str) -> Result:
    notes: list[str] = []
    problems: list[str] = []
    stem = f"{name.replace('-', '_')}-{version}"
    if not (path.name.startswith(f"{stem}-") and path.name.endswith("-py3-none-any.whl")):
        problems.append(f"Wheel {path.name}: expected {stem}-py3-none-any.whl.")
    try:
        archive = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        return Result(notes, [*problems, f"Wheel {path.name}: unreadable archive."])
    with archive:
        names = [item.filename for item in archive.infolist() if not item.is_dir()]
        found = [item for item in names if item.endswith(".dist-info/METADATA")]
        if len(found) != 1:
            return Result(notes, [*problems, f"Wheel {path.name}: METADATA not found."])
        message = Parser().parsestr(archive.read(found[0]).decode("utf-8"))
    problems += _check_metadata(message, name, version, f"Wheel {path.name}")
    if found[0].split("/")[0] != f"{stem}.dist-info":
        problems.append(f"Wheel {path.name}: the dist-info folder should be {stem}.dist-info.")
    if message.get("Description-Content-Type", "").split(";")[0].strip() != "text/markdown":
        problems.append(f"Wheel {path.name}: the README is not declared as text/markdown.")
    readme = str(message.get_payload())
    images = _IMAGE.findall(readme)
    wrong_images = image_problems(readme, ref)
    problems += [f"Wheel {path.name}: PyPI README, {item}." for item in wrong_images]
    if images and not wrong_images:
        notes.append(f"{path.name}: {len(images)} image(s) in the README: {', '.join(images)}.")
    readme = _IMAGE.sub("", readme)  # la suite ne concerne que les liens
    broken = relative_links(readme)
    if broken:
        problems.append(f"Wheel {path.name}: relative links in the PyPI README: {broken}.")
    refs = github_refs(readme)
    wrong = sorted({item for item in refs if item != ref})
    if wrong:
        problems.append(
            f"Wheel {path.name}: GitHub links of the PyPI README pinned to {wrong} "
            f"instead of tag {ref}."
        )
    elif refs:
        notes.append(f"{path.name}: {len(refs)} GitHub links of the README pinned to {ref}.")

    roots = {item.split("/")[0] for item in names}
    if roots != {PACKAGE, f"{stem}.dist-info"}:
        problems.append(
            f"Wheel {path.name}: unexpected content at the root: {sorted(roots)} "
            f"(expected: {PACKAGE} and {stem}.dist-info)."
        )
    if f"{PACKAGE}/__init__.py" not in names:
        problems.append(f"Wheel {path.name}: {PACKAGE}/__init__.py is missing.")

    shipped = {
        item[len(KNOWLEDGE_IN_WHEEL) :] for item in names if item.startswith(KNOWLEDGE_IN_WHEEL)
    }
    if not knowledge.is_dir():
        problems.append(f"Folder {knowledge} not found: the knowledge base cannot be checked.")
    else:
        expected = _knowledge_files(knowledge)
        if not shipped:
            problems.append(f"Wheel {path.name}: {KNOWLEDGE_IN_WHEEL} is missing.")
        elif shipped != expected:
            problems.append(
                f"Wheel {path.name}: {KNOWLEDGE_IN_WHEEL} differs from {knowledge}/ "
                f"(missing: {sorted(expected - shipped)}, "
                f"extra: {sorted(shipped - expected)})."
            )
        else:
            notes.append(f"{path.name}: {len(shipped)} files of the knowledge base.")
    return Result(notes, problems)


def _check_sdist(path: Path, name: str, version: str) -> Result:
    notes: list[str] = []
    problems: list[str] = []
    stem = f"{name.replace('-', '_')}-{version}"
    if path.name != f"{stem}.tar.gz":
        problems.append(f"Sdist {path.name}: expected {stem}.tar.gz.")
    try:
        with tarfile.open(path) as archive:
            member = archive.getmember(f"{stem}/PKG-INFO")
            extracted = archive.extractfile(member)
            text = extracted.read().decode("utf-8") if extracted else ""
    except (tarfile.TarError, KeyError, OSError):
        return Result(notes, [*problems, f"Sdist {path.name}: {stem}/PKG-INFO not found."])
    problems += _check_metadata(Parser().parsestr(text), name, version, f"Sdist {path.name}")
    if not problems:
        notes.append(f"{path.name}: PKG-INFO is conforming.")
    return Result(notes, problems)


def check_distributions(
    dist: Path, pyproject_text: str, knowledge: Path, tag: str | None = None
) -> Result:
    """Contrôle ``dist/`` ; ``problems`` est vide si tout est conforme.

    ``tag`` est le tag d'une release GitHub, vérifié contre « v » + la version du paquet.
    """
    name, version = project_identity(pyproject_text)
    notes = [f"Distribution {name} {version}."]
    problems: list[str] = []
    wheels = sorted(dist.glob("*.whl"))
    sdists = sorted(dist.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        problems.append(
            f"Expected one wheel and one sdist in {dist}, found {len(wheels)} wheel(s) "
            f"and {len(sdists)} sdist(s)."
        )
    for wheel in wheels:
        result = _check_wheel(wheel, name, version, knowledge, f"v{version}")
        notes += result.notes
        problems += result.problems
    for sdist in sdists:
        result = _check_sdist(sdist, name, version)
        notes += result.notes
        problems += result.problems
    if tag is not None:
        if tag != f"v{version}":
            problems.append(
                f"The release tag ({tag!r}) does not match the package version "
                f"('v{version}'): nothing is published."
            )
        else:
            notes.append(f"The release tag ({tag}) matches the version.")
    return Result(notes, problems)


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check the distributions before PyPI.")
    parser.add_argument("--dist", type=Path, default=Path("dist"))
    parser.add_argument("--pyproject", type=Path, default=Path("pyproject.toml"))
    parser.add_argument("--knowledge", type=Path, default=Path("knowledge"))
    parser.add_argument("--tag", help='tag of the GitHub release (checked against "v" + version)')
    options = parser.parse_args(sys.argv[1:] if arguments is None else arguments)
    try:
        text = options.pyproject.read_text(encoding="utf-8")
        result = check_distributions(options.dist, text, options.knowledge, options.tag)
    except (DistError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    for note in result.notes:
        print(note)
    for problem in result.problems:
        print(f"Error: {problem}", file=sys.stderr)
    return 1 if result.problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
