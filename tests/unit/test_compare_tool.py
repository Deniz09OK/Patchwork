"""``tools/compare.py``: a translation passes, any other change is caught.

Each check is shown on a faithful translation (it must pass) and on the same translation with one
change that the catalog or the rule does not explain (it must fail). The failing cases are the
proof that the tool detects what it is meant to detect.
"""

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

from tests.unit import french_text

ROOT = Path(__file__).parent.parent.parent
TOOL = ROOT / "tools" / "compare.py"


@pytest.fixture(scope="module")
def tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("compare_tool", TOOL)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["compare_tool"] = module
    spec.loader.exec_module(module)
    return module


# --- templates: same Jinja tags -------------------------------------------------------------

OLD_TEMPLATE = """\
<h2 id="resume">Résumé du scan</h2>
{% for limit in r.limits %}
<li>Limite : {{ limit }}</li>
{% endfor %}
{% if r.ai %}<p class="discret">{{ r.ai.notice }}</p>{% endif %}
"""
NEW_TEMPLATE = """\
<h2 id="summary">Scan summary</h2>
{% for limit in r.limits %}
<li>Limit: {{ limit }}</li>
{% endfor %}
{% if r.ai %}<p class="muted">{{ r.ai.notice }}</p>{% endif %}
"""


def test_a_template_with_translated_text_has_the_same_tags(tool: ModuleType) -> None:
    assert tool.compare_templates(OLD_TEMPLATE, NEW_TEMPLATE) == []


def test_spacing_inside_a_tag_is_not_a_change(tool: ModuleType) -> None:
    assert (
        tool.compare_templates(
            OLD_TEMPLATE, NEW_TEMPLATE.replace("{% if r.ai %}", "{%  if r.ai  %}")
        )
        == []
    )


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("{% if r.ai %}", "{% if r.ia %}"),
        ("{{ limit }}", "{{ limit|upper }}"),
        ("{% endif %}", "{% endfor %}"),
        ("{% endfor %}\n", "{% endfor %}\n{{ extra }}\n"),
        ("{% for limit in r.limits %}\n", ""),
    ],
)
def test_a_change_of_logic_in_a_template_is_caught(
    tool: ModuleType, before: str, after: str
) -> None:
    changed = NEW_TEMPLATE.replace(before, after)
    assert changed != NEW_TEMPLATE

    problems = tool.compare_templates(OLD_TEMPLATE, changed)

    assert problems
    assert any(line.startswith(("-", "+")) for line in problems)


def test_the_real_templates_have_the_same_tags_as_themselves(tool: ModuleType) -> None:
    for path in sorted((ROOT / "src" / "patchwork" / "report" / "templates").glob("*.j2")):
        source = path.read_text(encoding="utf-8")
        assert tool.jinja_tags(source), path.name
        assert tool.compare_templates(source, source) == []
        assert tool.compare_templates(source, source.replace("{% endif %}", "{% endfor %}", 1))


# --- renders: catalog round trip ------------------------------------------------------------

CATALOG = {
    "Rapport Patchwork": "Patchwork report",
    "Sondes actives": "Active probes",
    "Sondes": "Probes",
    "Résumé du scan": "Scan summary",
    "--discret": "--muted",
}
OLD_RENDER = """\
# Rapport Patchwork

## Résumé du scan

- Cible : `http://127.0.0.1:8081`
- Sondes actives : 3 Sondes
.discret { color: var(--discret); }
"""
NEW_RENDER = """\
# Patchwork report

## Scan summary

- Cible : `http://127.0.0.1:8081`
- Active probes : 3 Probes
.discret { color: var(--muted); }
"""


def test_a_pure_translation_passes_the_round_trip(tool: ModuleType) -> None:
    catalog = {**CATALOG, "Cible": "Target"}
    new = NEW_RENDER.replace("- Cible", "- Target")

    problems, used = tool.compare_render(OLD_RENDER, new, catalog)

    assert problems == []
    assert used == {
        "Rapport Patchwork": 1,
        "Résumé du scan": 1,
        "Cible": 1,
        "Sondes actives": 1,
        "Sondes": 1,
        "--discret": 1,
    }


def test_the_longest_catalog_key_wins_and_a_replacement_is_not_replaced_again(
    tool: ModuleType,
) -> None:
    text, used = tool.apply_catalog("Sondes actives, Sondes", CATALOG)
    assert text == "Active probes, Probes"
    assert used == {"Sondes actives": 1, "Sondes": 1}

    text, _ = tool.apply_catalog("ab", {"a": "b", "b": "c"})
    assert text == "bc"


def test_a_label_translated_but_missing_from_the_catalog_is_caught(tool: ModuleType) -> None:
    new = NEW_RENDER.replace("- Cible", "- Target")  # "Cible" is not in CATALOG

    problems, _ = tool.compare_render(OLD_RENDER, new, CATALOG)

    assert "-- Cible : `http://127.0.0.1:8081`" in problems
    assert "+- Target : `http://127.0.0.1:8081`" in problems


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("http://127.0.0.1:8081", "http://127.0.0.1:8082"),  # a value changed
        ("3 Probes", "4 Probes"),  # a number changed
        ("- Active probes : 3 Probes\n", ""),  # a line was lost
        ("## Scan summary\n", "## Scan summary\n\nNew paragraph.\n"),  # a line was added
        ("# Patchwork report", "## Patchwork report"),  # the structure changed
        ("Scan summary", "Scan  summary"),  # whitespace changed
    ],
)
def test_a_change_the_catalog_does_not_explain_is_caught(
    tool: ModuleType, before: str, after: str
) -> None:
    catalog = {**CATALOG, "Cible": "Target"}
    new = NEW_RENDER.replace("- Cible", "- Target")
    assert tool.compare_render(OLD_RENDER, new, catalog)[0] == []
    changed = new.replace(before, after)
    assert changed != new

    problems, _ = tool.compare_render(OLD_RENDER, changed, catalog)

    assert problems[:2] == ["--- old + catalog", "+++ new"]


def test_the_comparison_ignores_the_line_endings(tool: ModuleType, tmp_path: Path) -> None:
    old, new = tmp_path / "old", tmp_path / "new"
    old.mkdir()
    new.mkdir()
    (old / "a.md").write_bytes(b"Rapport Patchwork\r\n")
    (new / "a.md").write_bytes(b"Patchwork report\n")
    catalog = tmp_path / "catalog.json"
    catalog.write_text(json.dumps({"Rapport Patchwork": "Patchwork report"}), encoding="utf-8")

    code = tool.main(
        ["renders", "--catalog", str(catalog), "--old-dir", str(old), "--new-dir", str(new)]
    )

    assert code == 0


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("not json", "not valid JSON"),
        ('["a", "b"]', "must be a JSON object"),
        ('{"a": "b", "a": "c"}', "duplicate catalog entry: 'a'"),
        ('{"": "b"}', "invalid catalog entry"),
        ('{"a": 3}', "invalid catalog entry"),
    ],
)
def test_an_invalid_catalog_is_refused(tool: ModuleType, text: str, message: str) -> None:
    with pytest.raises(tool.UsageError, match=message):
        tool.load_catalog(text)


# --- ast: same tree modulo French literals --------------------------------------------------

OLD_MODULE = '''\
"""Module de messages."""

MODE = "active-safe"


def report(count: int, name: str) -> str:
    """Retourne le résumé."""
    if count > 3:
        return f"{count} page(s) explorée(s) pour {name}"
    return "Aucune technologie détectée."
'''
NEW_MODULE = '''\
"""Messages module."""

MODE = "active-safe"


def report(count: int, name: str) -> str:
    """Return the summary."""
    if count > 3:
        return f"{name}: {count} page(s) crawled"
    return "No technology detected."
'''


def test_a_translated_module_has_the_same_tree(tool: ModuleType) -> None:
    assert tool.compare_python(OLD_MODULE, NEW_MODULE, french_text.looks_french) == []


@pytest.mark.parametrize(
    ("before", "after", "expected"),
    [
        ('MODE = "active-safe"', 'MODE = "active_safe"', "constant 'active-safe' became"),
        ("count > 3", "count > 4", "constant 3 became 4"),
        ("count > 3", "count >= 3", "Gt became GtE"),
        (
            "def report(count: int, name: str)",
            "def report(count: int, label: str)",
            "'name' became",
        ),
        ('f"{name}: {count} page(s) crawled"', 'f"{count} page(s) crawled"', "placeholders"),
        ('"No technology detected."', "None", "became"),
        ('"No technology detected."', 'f"No technology detected {name}."', "became"),
        ('    return "No technology', '    count += 1\n    return "No technology', "items became"),
    ],
)
def test_a_change_that_is_not_a_translation_is_caught(
    tool: ModuleType, before: str, after: str, expected: str
) -> None:
    changed = NEW_MODULE.replace(before, after)
    assert changed != NEW_MODULE

    problems = tool.compare_python(OLD_MODULE, changed, french_text.looks_french)

    assert any(expected in problem for problem in problems), problems


def test_the_placeholders_of_a_translated_f_string_may_change_order(tool: ModuleType) -> None:
    reordered = NEW_MODULE.replace('f"{name}: {count} page(s) crawled"', 'f"{name}/{count}"')

    assert tool.compare_python(OLD_MODULE, reordered, french_text.looks_french) == []


def test_an_english_literal_must_stay_identical(tool: ModuleType) -> None:
    old = 'LEVEL = "info"\nTEXT = "Texte écrit."\n'
    assert (
        tool.compare_python(old, 'LEVEL = "info"\nTEXT = "Text."\n', french_text.looks_french) == []
    )

    problems = tool.compare_python(
        old, 'LEVEL = "debug"\nTEXT = "Text."\n', french_text.looks_french
    )

    assert problems == ["line 1: constant 'info' became 'debug'"]


def test_an_untranslated_literal_is_only_caught_on_request(tool: ModuleType) -> None:
    untranslated = NEW_MODULE.replace("No technology detected.", "Aucune technologie détectée.")

    assert tool.compare_python(OLD_MODULE, untranslated, french_text.looks_french) == []
    problems = tool.compare_python(
        OLD_MODULE, untranslated, french_text.looks_french, require_translated=True
    )
    assert problems == ["line 10: still French: 'Aucune technologie détectée.'"]


def test_the_real_cli_module_is_its_own_translation_and_a_mutation_is_caught(
    tool: ModuleType,
) -> None:
    source = (ROOT / "src" / "patchwork" / "cli.py").read_text(encoding="utf-8")
    assert tool.compare_python(source, source, french_text.looks_french) == []

    mutated = source.replace("ExitCode.USAGE_ERROR", "ExitCode.EXECUTION_ERROR", 1)
    problems = tool.compare_python(source, mutated, french_text.looks_french)

    assert problems
    assert "USAGE_ERROR" in problems[0]


# --- command line, git and exit codes -------------------------------------------------------


def git(repo: Path, *arguments: str) -> None:
    environment = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    subprocess.run(  # noqa: S603
        ["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid", *arguments],  # noqa: S607
        cwd=repo,
        env=environment,
        check=True,
        capture_output=True,
    )


def test_the_old_side_can_come_from_a_git_reference(
    tool: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    git(tmp_path, "init", "-q", "-b", "develop")
    (tmp_path / "view.py").write_bytes(b'TITLE = "Rapport Patchwork"\n')
    git(tmp_path, "add", "view.py")
    git(tmp_path, "commit", "-q", "-m", "old")
    monkeypatch.setattr(tool, "ROOT", tmp_path)
    (tmp_path / "view.py").write_bytes(b'TITLE = "Patchwork report"\n')
    (tmp_path / "catalog.json").write_text('{"Rapport Patchwork": "Patchwork report"}')

    code = tool.main(
        ["renders", "--catalog", str(tmp_path / "catalog.json"), "--old-ref", "HEAD", "view.py"]
    )

    assert code == 0
    assert "ok    view.py  (1 substitutions)" in capsys.readouterr().out

    (tmp_path / "view.py").write_bytes(b'TITLE = "Patchwork reports"\n')
    code = tool.main(
        ["renders", "--catalog", str(tmp_path / "catalog.json"), "--old-ref", "HEAD", "view.py"]
    )

    output = capsys.readouterr().out
    assert code == 1
    assert "FAIL  view.py" in output
    assert '+TITLE = "Patchwork reports"' in output
    assert output.strip().endswith("1 file(s): 0 ok, 1 failed; 1 substitutions; 0 unused entries")


def test_the_summary_lists_the_unused_catalog_entries(
    tool: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old, new = tmp_path / "old", tmp_path / "new"
    old.mkdir()
    new.mkdir()
    (old / "a.md").write_text("Cible\n", encoding="utf-8")
    (new / "a.md").write_text("Target\n", encoding="utf-8")
    catalog = tmp_path / "catalog.json"
    catalog.write_text(json.dumps({"Cible": "Target", "Inutile": "Unused"}), encoding="utf-8")

    code = tool.main(
        ["renders", "--catalog", str(catalog), "--old-dir", str(old), "--new-dir", str(new)]
    )

    assert code == 0
    assert "note  unused catalog entry: 'Inutile'" in capsys.readouterr().out


@pytest.mark.parametrize(
    "arguments",
    [
        ["templates", "a.j2"],  # neither --old-ref nor folders
        ["templates", "--old-ref", "HEAD"],  # no path
        ["templates", "--old-ref", "HEAD", "--old-dir", "x", "a.j2"],  # both modes
        ["templates", "--old-ref", "HEAD", "does/not/exist.j2"],  # unknown path
    ],
)
def test_a_usage_error_exits_with_code_two(
    tool: ModuleType, arguments: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert tool.main(arguments) == 2
    assert capsys.readouterr().err.startswith("error: ")


def test_a_missing_catalog_exits_with_code_two(
    tool: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = tool.main(
        [
            "renders",
            "--catalog",
            str(tmp_path / "none.json"),
            "--old-dir",
            str(tmp_path),
            "--new-dir",
            str(tmp_path),
        ]
    )

    assert code == 2
    assert "cannot read" in capsys.readouterr().err


def test_the_ast_command_uses_the_detector_of_the_english_only_rule(
    tool: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old, new = tmp_path / "old", tmp_path / "new"
    old.mkdir()
    new.mkdir()
    (old / "m.py").write_text('MESSAGE = "Rapport écrit."\nMODE = "passive"\n', encoding="utf-8")
    (new / "m.py").write_text('MESSAGE = "Report written."\nMODE = "passive"\n', encoding="utf-8")

    assert tool.main(["ast", "--old-dir", str(old), "--new-dir", str(new)]) == 0

    (new / "m.py").write_text('MESSAGE = "Report written."\nMODE = "active"\n', encoding="utf-8")
    assert tool.main(["ast", "--old-dir", str(old), "--new-dir", str(new)]) == 1
    assert "line 2: constant 'passive' became 'active'" in capsys.readouterr().out


def test_the_script_runs_from_the_command_line(tmp_path: Path) -> None:
    old, new = tmp_path / "old", tmp_path / "new"
    old.mkdir()
    new.mkdir()
    (old / "a.j2").write_text("<p>Cible : {{ r.target }}</p>\n", encoding="utf-8")
    (new / "a.j2").write_text("<p>Target: {{ r.target }}</p>\n", encoding="utf-8")
    command = [
        sys.executable,
        "-I",
        str(TOOL),
        "templates",
        "--old-dir",
        str(old),
        "--new-dir",
        str(new),
    ]

    done = subprocess.run(command, capture_output=True, text=True, check=False)  # noqa: S603

    assert done.returncode == 0, done.stderr
    assert done.stdout.splitlines() == ["ok    a.j2", "1 file(s): 1 ok, 0 failed"]
