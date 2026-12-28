"""Relative links and anchors in the Markdown documentation resolve, without any network access.

Checked files: the ``*.md`` files at the repository root and in ``demo/``, and every ``*.md`` file
under ``docs/`` (``tests/fixtures`` and ``knowledge`` are never scanned). Ignored: ``http(s)``,
``mailto`` and any other URL scheme, and anchors that point to a file that is not Markdown. Anchors
follow the GitHub rules: lowercase, accents kept, punctuation removed, spaces become hyphens, and a
repeated heading gets the suffixes ``-1``, ``-2``... Only ATX headings (``# Title``) are read.
"""

import os
import re
import unicodedata
from pathlib import Path
from urllib.parse import unquote

import pytest

ROOT = Path(__file__).parent.parent.parent
EXCLUDED = ("tests/fixtures", "knowledge")

_FENCE = re.compile(r"^\s*(```|~~~)")
_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
_CODE_SPAN = re.compile(r"(`+)(?:(?!\1).)+?\1")
_LINK = re.compile(r"!?\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*(<[^>]*>|[^)\s]*)(?:\s+\"[^\"]*\")?\s*\)")
_AUTOLINK = re.compile(r"<([A-Za-z][A-Za-z0-9+.-]*:[^>\s]*)>")
_HEADING = re.compile(r"^ {0,3}(#{1,6})[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$")
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def documentation_files(root: Path) -> list[Path]:
    """Markdown files at the root, in ``demo/`` and under ``docs/``, minus the excluded folders."""
    files = [*root.glob("*.md"), *(root / "demo").glob("*.md"), *(root / "docs").rglob("*.md")]
    return [
        path
        for path in sorted(files)
        if not any(path.relative_to(root).as_posix().startswith(prefix) for prefix in EXCLUDED)
    ]


def _without_code(text: str) -> str:
    """Text without fenced code blocks and HTML comments (line structure is kept)."""
    kept: list[str] = []
    fence = ""
    for line in _COMMENT.sub("", text).splitlines():
        marker = _FENCE.match(line)
        if fence:
            if marker and marker.group(1) == fence:
                fence = ""
            continue
        if marker:
            fence = marker.group(1)
            continue
        kept.append(line)
    return "\n".join(kept)


def github_slug(heading: str) -> str:
    """Anchor of a heading before the duplicate suffix: GitHub's own algorithm."""
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"[`*]", "", text).strip().lower()
    kept = (
        char
        for char in text
        if char in " -"
        or unicodedata.category(char)[0] in "LMN"
        or unicodedata.category(char) == "Pc"
    )
    return "".join(kept).replace(" ", "-")


def anchors(path: Path) -> set[str]:
    """Anchors available in a Markdown file, with ``-1``, ``-2``... for repeated headings."""
    occurrences: dict[str, int] = {}
    found: set[str] = set()
    for line in _without_code(path.read_text(encoding="utf-8")).splitlines():
        match = _HEADING.match(line)
        if match is None:
            continue
        base = github_slug(match.group(2))
        slug = base
        while slug in occurrences:
            occurrences[base] += 1
            slug = f"{base}-{occurrences[base]}"
        occurrences[slug] = 0
        found.add(slug)
    return found


def _exists_exactly(root: Path, path: Path) -> bool:
    """True if every part of the path exists with the same case (the CI runs on Linux too)."""
    try:
        parts = path.relative_to(root).parts
    except ValueError:
        return False
    current = root
    for part in parts:
        try:
            if part not in os.listdir(current):
                return False
        except OSError:  # a file where a folder was expected
            return False
        current = current / part
    return True


def _targets(path: Path) -> list[str]:
    text = _without_code(path.read_text(encoding="utf-8"))
    text = "\n".join(_CODE_SPAN.sub("", line) for line in text.splitlines())
    found = [match.group(1).strip("<>") for match in _LINK.finditer(text)]
    return found + _AUTOLINK.findall(text)


def broken_links(root: Path, files: list[Path]) -> list[str]:
    """One message per relative link or anchor that does not resolve."""
    problems: list[str] = []
    for source in files:
        label = source.relative_to(root).as_posix()
        for target in _targets(source):
            if not target or _SCHEME.match(target):
                continue
            raw_path, _, fragment = target.partition("#")
            destination = (
                source if not raw_path else source.parent / unquote(raw_path.split("?")[0])
            )
            destination = Path(os.path.normpath(destination))
            if not _exists_exactly(root, destination):
                problems.append(f"{label}: no such file or folder: {target}")
            elif fragment and destination.suffix == ".md" and destination.is_file():
                if unquote(fragment) not in anchors(destination):
                    problems.append(f"{label}: no such anchor: {target}")
    return problems


def test_relative_links_and_anchors_in_the_documentation_resolve() -> None:
    files = documentation_files(ROOT)

    names = {path.relative_to(ROOT).as_posix() for path in files}
    assert {"README.md", "README.fr.md", "docs/architecture.md", "docs/fr/scope.md"} <= names
    assert broken_links(ROOT, files) == []


# --- The checker itself, on a small synthetic tree ---


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    (tmp_path / "docs" / "fr").mkdir(parents=True)
    (tmp_path / "README.md").write_text(
        "# Title\n\n"
        "[ok](docs/guide.md#2-limites-strictes-appliquées-dans-le-code) "
        "[twice](docs/guide.md#exemple-1) [same file](#title) [folder](docs/) "
        "[web](https://example.org/a#b) [mail](mailto:a@example.org) "
        "[picture](docs/logo.png#anything)\n",
        encoding="utf-8",
    )
    (tmp_path / "docs" / "guide.md").write_text(
        "# Guide\n\n## 2. Limites strictes (appliquées dans le code)\n\n## Exemple\n\n## Exemple\n"
        "\n```\n## Not a heading\n[hidden](nowhere.md#nothing)\n```\n",
        encoding="utf-8",
    )
    (tmp_path / "docs" / "logo.png").write_bytes(b"png")
    return tmp_path


def test_the_checker_accepts_valid_links_accents_duplicates_and_non_markdown_anchors(
    tree: Path,
) -> None:
    assert broken_links(tree, documentation_files(tree)) == []


@pytest.mark.parametrize(
    ("link", "expected"),
    [
        ("[x](docs/guide.md#invented-anchor)", "no such anchor: docs/guide.md#invented-anchor"),
        ("[x](docs/guide.md#not-a-heading)", "no such anchor: docs/guide.md#not-a-heading"),
        ("[x](docs/guide.md#exemple-2)", "no such anchor: docs/guide.md#exemple-2"),
        ("[x](#invented)", "no such anchor: #invented"),
        ("[x](docs/missing.md)", "no such file or folder: docs/missing.md"),
        ("[x](docs/Guide.md)", "no such file or folder: docs/Guide.md"),
        ("[x](../outside.md)", "no such file or folder: ../outside.md"),
    ],
)
def test_the_checker_reports_invented_anchors_and_missing_files(
    tree: Path, link: str, expected: str
) -> None:
    readme = tree / "README.md"
    readme.write_text(readme.read_text(encoding="utf-8") + f"\n{link}\n", encoding="utf-8")

    assert broken_links(tree, documentation_files(tree)) == [f"README.md: {expected}"]


def test_the_anchor_rules_follow_github() -> None:
    assert github_slug("3. Dans le périmètre (MVP)") == "3-dans-le-périmètre-mvp"
    assert github_slug("Respect de `robots.txt`") == "respect-de-robotstxt"
    assert github_slug("Active mode (`--mode active-safe`)") == "active-mode---mode-active-safe"
    assert github_slug("Q&A: a_b  c") == "qa-a_b--c"
    assert github_slug("[Link](x.md) **bold**") == "link-bold"
