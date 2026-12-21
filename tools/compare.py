"""Proof tools for the English migration: show that a change is a translation and nothing else.

Temporary maintainer tool (standard library only, no network). It is removed when the migration is
finished. Three checks, one sub-command each:

    python tools/compare.py templates  --old-ref REF PATH [PATH...]
    python tools/compare.py renders    --catalog FILE --old-ref REF PATH [PATH...]
    python tools/compare.py ast        [--require-translated] --old-ref REF PATH [PATH...]

``templates``
    Two versions of a Jinja template must contain exactly the same sequence of Jinja tags
    (``{% ... %}`` and ``{{ ... }}``): same logic, only the literal text differs.

``renders``
    The old text, after applying the catalog (a JSON object ``{"old text": "new text", ...}``), must
    equal the new text byte for byte. The catalog is applied in a single pass, longest key first,
    so a replacement is never replaced again. Any remaining difference is a change that the
    catalog does not explain. Used for the reference renderings (Markdown, HTML, JSON).

``ast``
    Two versions of a Python module must have the same syntax tree, except that a string literal
    which is French in the old version may be any string in the new one (an f-string keeps the
    same set of placeholders; their order may change). Every other constant, name, call and
    statement must be identical.

Where the files come from: ``--old-ref REF`` reads the old version with ``git show REF:PATH`` and
the new version from the working tree; ``--old-dir DIR --new-dir DIR`` compares two folders (the
names default to every file of the old folder). Line endings are normalized to LF on both sides.
Exit code: 0 all identical modulo translation, 1 at least one difference, 2 usage error.
"""

import argparse
import ast
import difflib
import importlib.util
import json
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

MAX_DIFF_LINES = 40
ROOT = Path(__file__).resolve().parent.parent
DETECTOR = ROOT / "tests" / "unit" / "french_text.py"


class UsageError(Exception):
    """Invalid arguments, missing file or unreadable catalog: nothing was compared."""


@dataclass(frozen=True)
class Pair:
    name: str
    old: str
    new: str


def normalize(data: bytes) -> str:
    return data.decode("utf-8").replace("\r\n", "\n")


# --- Reading the two sides ------------------------------------------------------------------


def _git_show(ref: str, path: str) -> str:
    result = subprocess.run(
        ["git", "show", f"{ref}:{path}"], capture_output=True, check=False, cwd=ROOT
    )
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace").strip().splitlines()[-1:]
        raise UsageError(f"cannot read {path} at {ref}: {''.join(detail)}")
    return normalize(result.stdout)


def _read(path: Path) -> str:
    try:
        return normalize(path.read_bytes())
    except OSError as error:
        raise UsageError(f"cannot read {path}: {error.strerror or error}") from None


def read_pairs(
    paths: Sequence[str], *, old_ref: str | None, old_dir: str | None, new_dir: str | None
) -> list[Pair]:
    if old_ref is not None:
        if old_dir or new_dir:
            raise UsageError("use either --old-ref or --old-dir/--new-dir, not both")
        if not paths:
            raise UsageError("give at least one PATH to compare")
        return [Pair(path, _git_show(old_ref, path), _read(ROOT / path)) for path in paths]
    if not old_dir or not new_dir:
        raise UsageError("give --old-ref REF, or both --old-dir and --new-dir")
    old_root, new_root = Path(old_dir), Path(new_dir)
    if not old_root.is_dir() or not new_root.is_dir():
        raise UsageError("--old-dir and --new-dir must be existing folders")
    names = list(paths) or sorted(
        item.relative_to(old_root).as_posix() for item in old_root.rglob("*") if item.is_file()
    )
    if not names:
        raise UsageError("the old folder contains no file")
    return [Pair(name, _read(old_root / name), _read(new_root / name)) for name in names]


# --- templates: same Jinja tags -------------------------------------------------------------

_JINJA_TAG = re.compile(r"\{%.*?%\}|\{\{.*?\}\}", re.DOTALL)


def jinja_tags(source: str) -> list[str]:
    """Statement and expression tags in order; comments and plain text are not logic."""
    return [" ".join(tag.split()) for tag in _JINJA_TAG.findall(source)]


def compare_templates(old: str, new: str) -> list[str]:
    old_tags, new_tags = jinja_tags(old), jinja_tags(new)
    if old_tags == new_tags:
        return []
    lines = difflib.unified_diff(old_tags, new_tags, "old tags", "new tags", n=1, lineterm="")
    return [f"{len(old_tags)} tags in the old template, {len(new_tags)} in the new one", *lines]


# --- renders: catalog round trip ------------------------------------------------------------


def load_catalog(text: str) -> dict[str, str]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        keys = [key for key, _ in pairs]
        repeated = sorted({key for key in keys if keys.count(key) > 1})
        if repeated:
            raise UsageError(f"duplicate catalog entry: {repeated[0]!r}")
        return dict(pairs)

    try:
        data = json.loads(text, object_pairs_hook=reject_duplicates)
    except ValueError as error:
        raise UsageError(f"the catalog is not valid JSON: {error}") from None
    if not isinstance(data, dict):
        raise UsageError("the catalog must be a JSON object")
    for key, value in data.items():
        if not key or not isinstance(value, str):
            raise UsageError(f"invalid catalog entry: {key!r}")
    return data


def apply_catalog(text: str, catalog: dict[str, str]) -> tuple[str, Counter[str]]:
    """Single pass, longest key first; returns the new text and how often each key was used."""
    used: Counter[str] = Counter()
    if not catalog:
        return text, used
    pattern = re.compile(
        "|".join(re.escape(key) for key in sorted(catalog, key=lambda k: (-len(k), k)))
    )

    def replace(match: re.Match[str]) -> str:
        used[match.group(0)] += 1
        return catalog[match.group(0)]

    return pattern.sub(replace, text), used


def compare_render(old: str, new: str, catalog: dict[str, str]) -> tuple[list[str], Counter[str]]:
    expected, used = apply_catalog(old, catalog)
    if expected == new:
        return [], used
    lines = difflib.unified_diff(
        expected.splitlines(), new.splitlines(), "old + catalog", "new", n=1, lineterm=""
    )
    return list(lines), used


# --- ast: same tree modulo French literals --------------------------------------------------


class _Walker:
    def __init__(self, is_french: Callable[[str], bool], *, require_translated: bool) -> None:
        self.is_french = is_french
        self.require_translated = require_translated
        self.problems: list[str] = []

    def problem(self, old: ast.AST, message: str) -> None:
        line = getattr(old, "lineno", None)
        where = f"line {line}" if line else type(old).__name__
        self.problems.append(f"{where}: {message}")

    def _joined_text(self, node: ast.JoinedStr) -> str:
        return "".join(
            str(part.value) if isinstance(part, ast.Constant) else "{}" for part in node.values
        )

    def compare(self, old: object, new: object) -> None:
        if isinstance(old, list) and isinstance(new, list):
            if len(old) != len(new):
                anchor = old[0] if old and isinstance(old[0], ast.AST) else ast.Pass()
                self.problem(anchor, f"{len(old)} items became {len(new)}")
                return
            for old_item, new_item in zip(old, new, strict=True):
                self.compare(old_item, new_item)
        elif isinstance(old, ast.AST) and isinstance(new, ast.AST):
            self._compare_nodes(old, new)
        elif type(old) is not type(new) or old != new:
            self.problems.append(f"value {old!r} became {new!r}")

    def _compare_nodes(self, old: ast.AST, new: ast.AST) -> None:
        if type(old) is not type(new):
            self.problem(old, f"{type(old).__name__} became {type(new).__name__}")
            return
        if isinstance(old, ast.Constant) and isinstance(new, ast.Constant):
            self._compare_constants(old, new)
            return
        if isinstance(old, ast.JoinedStr) and isinstance(new, ast.JoinedStr):
            if self.is_french(self._joined_text(old)):
                self._compare_translated_fstring(old, new)
                return
        for field in old._fields:
            self.compare(getattr(old, field, None), getattr(new, field, None))

    def _compare_constants(self, old: ast.Constant, new: ast.Constant) -> None:
        if isinstance(old.value, str) and self.is_french(old.value):
            if not isinstance(new.value, str):
                self.problem(old, f"a French text became {new.value!r}")
            elif self.require_translated and self.is_french(new.value):
                self.problem(old, f"still French: {new.value[:60]!r}")
            return
        if type(old.value) is not type(new.value) or old.value != new.value:
            self.problem(old, f"constant {old.value!r} became {new.value!r}")

    def _compare_translated_fstring(self, old: ast.JoinedStr, new: ast.JoinedStr) -> None:
        def holes(node: ast.JoinedStr) -> list[str]:
            return sorted(
                ast.dump(part) for part in node.values if isinstance(part, ast.FormattedValue)
            )

        if holes(old) != holes(new):
            self.problem(old, "the placeholders of an f-string changed")
            return
        if self.require_translated and self.is_french(self._joined_text(new)):
            self.problem(old, f"still French: {self._joined_text(new)[:60]!r}")


def compare_python(
    old: str,
    new: str,
    is_french: Callable[[str], bool],
    *,
    require_translated: bool = False,
) -> list[str]:
    try:
        old_tree, new_tree = ast.parse(old), ast.parse(new)
    except SyntaxError as error:
        return [f"syntax error: {error}"]
    walker = _Walker(is_french, require_translated=require_translated)
    walker.compare(old_tree, new_tree)
    return walker.problems


def load_detector() -> Callable[[str], bool]:
    """The same French detector as the permanent "English only" test."""
    spec = importlib.util.spec_from_file_location("french_text", DETECTOR)
    if spec is None or spec.loader is None:
        raise UsageError(f"cannot load {DETECTOR}")
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("french_text", module)
    spec.loader.exec_module(module)
    detector: Callable[[str], bool] = module.looks_french
    return detector


# --- Command line ---------------------------------------------------------------------------


def _report(name: str, problems: list[str], detail: str, out: Callable[[str], None]) -> bool:
    if not problems:
        out(f"ok    {name}{detail}")
        return True
    out(f"FAIL  {name}")
    for line in problems[:MAX_DIFF_LINES]:
        out(f"      {line}")
    if len(problems) > MAX_DIFF_LINES:
        out(f"      ... {len(problems) - MAX_DIFF_LINES} more line(s)")
    return False


def run(args: argparse.Namespace, out: Callable[[str], None] = print) -> int:
    catalog: dict[str, str] = {}
    is_french: Callable[[str], bool] | None = None
    if args.command == "renders":
        catalog = load_catalog(_read(Path(args.catalog)))
    if args.command == "ast":
        is_french = load_detector()
    pairs = read_pairs(args.paths, old_ref=args.old_ref, old_dir=args.old_dir, new_dir=args.new_dir)
    passed = 0
    used_total: Counter[str] = Counter()
    for pair in pairs:
        detail = ""
        if args.command == "templates":
            problems = compare_templates(pair.old, pair.new)
        elif args.command == "renders":
            problems, used = compare_render(pair.old, pair.new, catalog)
            used_total.update(used)
            detail = f"  ({sum(used.values())} substitutions)"
        else:
            assert is_french is not None
            problems = compare_python(
                pair.old, pair.new, is_french, require_translated=args.require_translated
            )
        passed += _report(pair.name, problems, detail, out)
    failed = len(pairs) - passed
    summary = f"{len(pairs)} file(s): {passed} ok, {failed} failed"
    if args.command == "renders":
        unused = sorted(set(catalog) - set(used_total))
        summary += f"; {sum(used_total.values())} substitutions; {len(unused)} unused entries"
        for key in unused:
            out(f"note  unused catalog entry: {key!r}")
    out(summary)
    return 1 if failed else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="compare.py", description="Check that a change is a translation and nothing else."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (
        ("templates", "same sequence of Jinja tags"),
        ("renders", "old text + catalog == new text"),
        ("ast", "same Python tree modulo French string literals"),
    ):
        sub = commands.add_parser(name, help=text)
        sub.add_argument("--old-ref", help="read the old version with git show REF:PATH")
        sub.add_argument("--old-dir", help="folder with the old files")
        sub.add_argument("--new-dir", help="folder with the new files")
        sub.add_argument("paths", nargs="*", metavar="PATH")
        if name == "renders":
            sub.add_argument("--catalog", required=True, help="JSON object {old: new}")
        if name == "ast":
            sub.add_argument(
                "--require-translated",
                action="store_true",
                help="also fail if a French literal is still French in the new version",
            )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except UsageError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
