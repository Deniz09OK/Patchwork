"""Detection of French text in the shipped files, for the "English only" rule.

The detector is deliberately conservative: it reports a text as French when it contains a letter
that is specific to French (``é``, ``è``, ``ç``...), an apostrophe elision (``l'IA``, ``n'est``),
or enough French function words. It never decides anything about the *meaning* of a text.

Scanners return ``Finding`` items (line number and a short excerpt) for each kind of file:

- ``python_findings``: string literals of a Python module (docstrings and comments are ignored);
  the module-level constants that hold data in French can be left out by name, and
  ``data_problems`` checks that each of these names is still a constant that needs it;
- ``template_findings``: text nodes of a Jinja template (markup, CSS and tags are ignored);
- ``yaml_findings`` and ``json_findings``: string values of a YAML or JSON document (keys and,
  for YAML, comments are ignored);
- ``text_findings``: lines of a Markdown or workflow file (workflow comments can be ignored).

``scanned_files`` lists the shipped files that must be in English, ``file_findings`` scans one.
"""

import ast
import json
import re
from collections import Counter
from collections.abc import Collection, Iterator
from dataclasses import dataclass
from pathlib import Path

import yaml

# Letters used in French and (almost) never in English prose or code.
_ACCENTS = re.compile(r"[àâçéèêëîïôùûœÀÂÇÉÈÊËÎÏÔÙÛŒ]")
# Apostrophe elisions: « l'IA », « n'est », « qu'il ». Never English contractions ("don't").
_ELISION = re.compile(r"(?<!\w)(?:l|d|n|qu|s|c|j)'(?=[A-Za-z])", re.IGNORECASE)
_WORD = re.compile(r"(?<![\w'-])[A-Za-z]+(?![\w-])")
# French function words and domain words that are not English words.
_STRONG_WORDS = frozenset(
    "le la les des du de une est sont avec dans aucun aucune cette ces qui jamais uniquement doit "
    "peut sera nous vous votre vos fichier fichiers cible cibles jeton rapport rapports sonde "
    "sondes composant composants dossier avertissement erreur donnees exemple invalide invalides "
    "requis requise requises injoignable interdit interdite interdits fournisseur compteurs "
    "origine champ champs texte textes ressource ressources obligatoire attendu attendue "
    "inattendu inattendue trop tous tout toute toutes mais donc ainsi selon moins "
    "faible faibles moyenne moyennes critique critiques inconnu inconnue inconnus inconnues "
    "indisponible indisponibles objet contenu binaire concluant concluante concluantes "
    "profondeur niveau".split()
)
# Short joining words that no word count can recognize: French when they are the whole text.
_STANDALONE_WORDS = frozenset({"et", "ou", "non", "oui"})
# Weak words are also English words or fragments ("sans-serif", "pour", "par", "et al.").
# They only count together with other French words.
_WEAK_WORDS = frozenset("sans pour par en et ou ne pas sur au aux".split())
# English function words: they outweigh isolated French words (code, identifiers, quotations).
_ENGLISH_WORDS = frozenset(
    "the is are with without and of to for that this not no from in on as or it be by an at if "
    "then when which only never all any can cannot must should".split()
)
# The name of the language is allowed (language selector of the bilingual documents).
_LANGUAGE_NAME = re.compile(r"\bFrançais\b")
_FRENCH_LANG_ATTRIBUTE = re.compile(r"""\blang\s*=\s*["']fr["']""", re.IGNORECASE)
_SENTENCE_END = re.compile(r"[.;:!?]\s|\s[—–-]\s|\n")
_EXCERPT = 90


@dataclass(frozen=True, slots=True)
class Finding:
    """A French text: its line (0 if unknown) and the whole text, on one line."""

    line: int
    text: str

    @property
    def excerpt(self) -> str:
        return self.text[:_EXCERPT]


def _reads_french(words: list[str]) -> bool:
    strong = sum(1 for word in words if word in _STRONG_WORDS)
    weak = sum(1 for word in words if word in _WEAK_WORDS)
    english = sum(1 for word in words if word in _ENGLISH_WORDS)
    score = 2 * strong + weak
    return score >= 2 and score > 2 * english


def looks_french(text: str) -> bool:
    """True if ``text`` reads as French prose (specific letters, elisions or enough words).

    The words are weighed over the whole text and over each sentence on its own, so that a
    French sentence is still found in a text that is mostly English (a half-translated message).
    """
    cleaned = _LANGUAGE_NAME.sub(" ", text)
    if _ACCENTS.search(cleaned) or _ELISION.search(cleaned):
        return True
    if cleaned.strip().lower() in _STANDALONE_WORDS:
        return True
    if _reads_french([word.lower() for word in _WORD.findall(cleaned)]):
        return True
    sentences = (part for part in _SENTENCE_END.split(cleaned) if part.strip())
    return any(
        _reads_french([word.lower() for word in _WORD.findall(sentence)]) for sentence in sentences
    )


def _oneline(text: str) -> str:
    return " ".join(text.split())


# --- Python ---------------------------------------------------------------------------------


def docstring_nodes(tree: ast.AST) -> set[int]:
    """``id`` of the string nodes that are docstrings (module, class and function level)."""
    found: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            body = node.body
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                found.add(id(body[0].value))
    return found


def string_literals(tree: ast.AST) -> Iterator[tuple[int, str]]:
    """Runtime string literals as ``(line, text)``; an f-string is one text with ``{}`` holes."""
    docstrings = docstring_nodes(tree)
    inside_fstring: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            inside_fstring.update(id(part) for part in ast.walk(node) if part is not node)
            yield (
                node.lineno,
                "".join(
                    str(part.value) if isinstance(part, ast.Constant) else "{}"
                    for part in node.values
                ),
            )
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in docstrings
            and id(node) not in inside_fstring
        ):
            yield node.lineno, node.value


def _french_literals(tree: ast.AST) -> list[Finding]:
    found = [
        Finding(line, _oneline(text)) for line, text in string_literals(tree) if looks_french(text)
    ]
    return sorted(found, key=lambda item: (item.line, item.text))


def _constant_name(node: ast.stmt) -> str | None:
    """Name of a plain constant definition (``NAME = value`` or ``NAME: type = value``)."""
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        target = node.targets[0]
    elif isinstance(node, ast.AnnAssign) and node.value is not None:
        target = node.target
    else:
        return None
    return target.id if isinstance(target, ast.Name) else None


def python_findings(source: str, *, data: Collection[str] = ()) -> list[Finding]:
    """French string literals of a module, in line order (docstrings and comments excluded).

    ``data``: exact names of the module-level constants whose value is not read. Everything else
    in the module is still read, including a variable with the same name inside a function.
    """
    tree = ast.parse(source)
    tree.body = [node for node in tree.body if _constant_name(node) not in data]
    return _french_literals(tree)


def _bound_names(tree: ast.AST) -> Iterator[str]:
    """Names bound by an assignment, a definition, an argument or an import, at any level."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            yield node.id
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            yield node.name
        elif isinstance(node, ast.arg):
            yield node.arg
        elif isinstance(node, ast.alias):
            yield (node.asname or node.name).split(".")[0]


def data_problems(source: str, data: Collection[str]) -> list[str]:
    """Why a name of ``data`` cannot be exempt: one message per problem, in the order of ``data``.

    An exempt name is defined exactly once, by a plain assignment at module level, and its value
    still contains French text.
    """
    tree = ast.parse(source)
    bound = Counter(_bound_names(tree))
    problems: list[str] = []
    for name in data:
        constants = [node for node in tree.body if _constant_name(node) == name]
        if not bound[name]:
            problems.append(f"{name} is not defined")
        elif not constants:
            problems.append(f"{name} is not a constant defined at module level")
        elif len(constants) > 1:
            problems.append(f"{name} is defined {len(constants)} times at module level")
        elif bound[name] > 1:
            problems.append(f"{name} is also defined outside its module-level constant")
        elif not _french_literals(constants[0]):
            problems.append(f"{name} has no French text left")
    return problems


# --- Templates, YAML, text ------------------------------------------------------------------

_JINJA = re.compile(r"\{%.*?%\}|\{\{.*?\}\}|\{#.*?#\}", re.DOTALL)
_STYLE_BLOCK = re.compile(r"<style\b.*?</style>", re.DOTALL | re.IGNORECASE)
_HTML_TAG = re.compile(r"<[^>]*>")


def _blank(pattern: re.Pattern[str], source: str) -> str:
    """Replace each match by spaces and newlines, so that line numbers stay the same."""
    return pattern.sub(lambda match: re.sub(r"[^\n]", " ", match.group(0)), source)


def template_findings(source: str) -> list[Finding]:
    """Text nodes of a Jinja/HTML template, plus a ``lang="fr"`` attribute if any."""
    found: list[Finding] = []
    for number, line in enumerate(source.splitlines(), start=1):
        if _FRENCH_LANG_ATTRIBUTE.search(line):
            found.append(Finding(number, _oneline(line)))
    text = _blank(_HTML_TAG, _blank(_JINJA, _blank(_STYLE_BLOCK, source)))
    for number, line in enumerate(text.splitlines(), start=1):
        if looks_french(line):
            found.append(Finding(number, _oneline(line)))
    return sorted(found, key=lambda item: (item.line, item.text))


def _strings(value: object) -> Iterator[str]:
    """String values of a loaded YAML or JSON document (never the keys)."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def yaml_findings(source: str) -> list[Finding]:
    """French lines in the string values of a YAML document (keys and comments are ignored)."""
    lines = source.splitlines()
    found = [
        Finding(_find_line(lines, part), _oneline(part))
        for text in _strings(yaml.safe_load(source))
        for part in (text.splitlines() or [text])
        if looks_french(part)
    ]
    return sorted(found, key=lambda item: (item.line, item.text))


def json_findings(source: str) -> list[Finding]:
    """French lines in the string values of a JSON document (keys are ignored)."""
    lines = source.splitlines()
    found = [
        Finding(_find_line(lines, part[:40]), _oneline(part))
        for text in _strings(json.loads(source))
        for part in (text.splitlines() or [text])
        if looks_french(part)
    ]
    return sorted(found, key=lambda item: (item.line, item.text))


def _find_line(lines: list[str], fragment: str) -> int:
    """Best-effort line number of the first words of ``fragment`` in ``lines`` (0 if absent)."""
    key = " ".join(fragment.split()[:4])
    for number, line in enumerate(lines, start=1):
        if key and key in " ".join(line.split()):
            return number
    return 0


def text_findings(source: str, *, skip_comments: bool = False) -> list[Finding]:
    """French lines of a text file; with ``skip_comments`` lines starting with ``#`` are ignored."""
    found: list[Finding] = []
    for number, line in enumerate(source.splitlines(), start=1):
        if skip_comments and line.lstrip().startswith("#"):
            continue
        if looks_french(line):
            found.append(Finding(number, _oneline(line)))
    return found


# --- The shipped files that must be in English ------------------------------------------------

# Glob (relative to the repository root) and kind of each group of files. The French documents
# (``*.fr.md``, ``docs/fr/``) and the tests are not part of the rule.
ZONES: tuple[tuple[str, str], ...] = (
    ("src/patchwork/**/*.py", "python"),
    ("src/patchwork/report/templates/*.j2", "template"),
    ("src/patchwork/report/schemas/*.json", "json"),
    ("knowledge/**/*.yaml", "yaml"),
    ("knowledge/**/*.md", "text"),
    ("tools/*.py", "python"),
    (".github/workflows/*.yml", "workflow"),
    (".github/ISSUE_TEMPLATE/*.yml", "yaml"),
    ("demo/**/*.md", "text"),
    ("demo/**/*.conf", "text"),
    ("demo/**/*.sh", "text"),
    ("demo/**/*.html", "template"),
    ("demo/**/Dockerfile", "text"),
    ("demo/*.yaml", "yaml"),
    (".github/*.md", "text"),
    ("docs/*.md", "text"),
    ("docs/demo/*.md", "text"),
    ("*.md", "text"),
)
_FRENCH_DOCUMENT = re.compile(r"\.fr\.md$")


def scanned_files(root: Path) -> dict[str, str]:
    """Relative path (POSIX) -> kind of every file covered by the "English only" rule."""
    found: dict[str, str] = {}
    for pattern, kind in ZONES:
        for path in sorted(root.glob(pattern)):
            relative = path.relative_to(root).as_posix()
            if path.is_file() and not _FRENCH_DOCUMENT.search(relative):
                found.setdefault(relative, kind)
    return found


def file_findings(
    root: Path, relative: str, kind: str, *, data: Collection[str] = ()
) -> list[Finding]:
    """French findings of one file of ``scanned_files`` (``data``: see ``python_findings``)."""
    source = (root / relative).read_bytes().decode("utf-8")
    if kind == "python":
        return python_findings(source, data=data)
    if kind == "template":
        return template_findings(source)
    if kind == "json":
        return json_findings(source)
    if kind == "yaml":
        return yaml_findings(source)
    return text_findings(source, skip_comments=kind == "workflow")
