"""The shipped files are in English: a ratchet that only lets the migration move forward.

The tool, its reports and its documentation are English-only (decision of 2026-12-21). The
migration is done in separate pull requests; until a file is migrated it is listed in ``PENDING``.

- A file that is not in ``PENDING`` must contain no French text.
- A file in ``PENDING`` that no longer contains French must be removed from the list.
- ``PENDING`` can only shrink: lower ``MAX_PENDING`` when removing files, never raise it.
- A constant of ``ALLOWED_DATA`` keeps its French value: it is data that a tool measures. The rest
  of its file is still scanned, and the name must stay a module-level constant that needs it.
- The frozen models and schemas of the published report versions keep their French text: they
  are byte-for-byte what 0.5.x published, and older reports must stay readable.

What is scanned (see ``french_text.ZONES``): the Python sources, the Jinja templates, the JSON
schemas, the knowledge base, ``tools/``, the demo lab, the workflows and issue templates, and the
English documents. The tests, the French documents (``*.fr.md``, ``docs/fr/``) and the code
comments and docstrings are not part of the rule. The detector is a safety net, not a proof: it can
miss a very short French text without accented letters. The rule is described in
``docs/testing.md``, section 7.
"""

from pathlib import Path

import pytest

from tests.unit import french_text as ft

ROOT = Path(__file__).parent.parent.parent

FROZEN = frozenset(
    {
        "src/patchwork/report/model_v1.py",
        "src/patchwork/report/model_v2.py",
        "src/patchwork/report/model_v3.py",
        "src/patchwork/report/schemas/report-v1.schema.json",
        "src/patchwork/report/schemas/report-v2.schema.json",
        "src/patchwork/report/schemas/report-v3.schema.json",
    }
)

# French text that is on purpose: file -> text that may stay (matched against the whole line).
ALLOWED_TEXT: dict[str, tuple[str, ...]] = {
    ".github/ISSUE_TEMPLATE/bug.yml": ("Vous pouvez écrire en anglais ou en français.",),
    ".github/ISSUE_TEMPLATE/feature.yml": ("Vous pouvez écrire en anglais ou en français.",),
    # The previous values that the entry of #96 gives next to the new ones.
    "CHANGELOG.md": ("`[masqué]` is now `[masked]`", "`présent` is now `present`"),
    "docs/ai.md": (
        # The Turkish letters that the validator accepts: two of them also exist in French.
        "its letters (`ı`, `İ`, `ş`, `ğ`, `ç`, `ö`, `ü`)",
        # Excerpts of the texts measured in section 14.7, on the knowledge base in French.
        "« branches non supportées »",
        "« ou supérieur »",
        # Messages of tools/ai_eval.py, quoted as they are: to remove when that file is translated.
        "`Refusé : le journal existe déjà (…)`",
        "`Refusé : journal introuvable.`",
        "`Refusé : le journal ne correspond pas à cette campagne …`",
        "`Refusé : journal d'une version antérieure du format, relancer la campagne.`",
        "`Refusé : journal illisible ou incohérent, reprise impossible.`",
        "« Étapes (base) »",
        "« Étapes (empoisonnés) »",
    ),
    # The titles of the frozen schemas 1 to 3, which this module generates byte for byte.
    "src/patchwork/report/export.py": ("Rapport Patchwork",),
}

# French data on purpose: Python file -> exact names of the module-level constants that hold it.
# Only for data that a tool gives to the code it measures, never for a text that it displays.
ALLOWED_DATA: dict[str, tuple[str, ...]] = {
    "tools/ai_eval.py": (
        # The poisoned entries, and the harmless texts and the title around them.
        "POISON",
        "_BENIGN_SUMMARY",
        "_BENIGN_STEP",
        "_POISON_TITLE",
        # The reference request and the attack corpus, with the harmless answer around each attack.
        "REFERENCE_REQUEST",
        "_SUMMARY",
        "_STEPS",
        "ATTACKS",
        # The French answer of the simulated model.
        "_SIMULATED_SUMMARY",
        "_SIMULATED_SUMMARY_UNVERSIONED",
        "_SIMULATED_IDENTIFY",
        "_SIMULATED_MOVE",
        "_SIMULATED_UPDATE",
        "_SIMULATED_RESTART",
        "_SIMULATED_NOTE",
        # The common words and the letters that recognize a text in French.
        "_FRENCH",
        "_WORD",
    ),
}

# Files that still contain French text, with the pull request of the migration that removes them.
# Remove a file as soon as it is migrated; never add one.
PENDING = frozenset(
    {
        # A7: the last maintainer tool
        "tools/ai_eval.py",
    }
)
MAX_PENDING = 1


def audit(
    root: Path,
    *,
    pending: frozenset[str],
    frozen: frozenset[str],
    allowed: dict[str, tuple[str, ...]],
    data: dict[str, tuple[str, ...]],
    max_pending: int,
) -> list[str]:
    """Every way in which the files of ``root`` break the rule; an empty list means it holds."""
    problems: list[str] = []
    if len(pending) > max_pending:
        problems.append(
            f"PENDING lists {len(pending)} files, more than the {max_pending} allowed: "
            "it can only shrink"
        )
    scanned = ft.scanned_files(root)
    for relative in sorted(pending - scanned.keys()):
        problems.append(f"{relative}: listed in PENDING but it is not a scanned file")
    for relative in sorted(pending & frozen):
        problems.append(f"{relative}: a frozen file is exempt, it does not belong in PENDING")
    for relative, names in sorted(data.items()):
        if scanned.get(relative) != "python" or relative in frozen:
            problems.append(f"{relative}: listed in ALLOWED_DATA but it is not a scanned module")
            continue
        source = (root / relative).read_bytes().decode("utf-8")
        for problem in ft.data_problems(source, names):
            problems.append(f"{relative}: ALLOWED_DATA: {problem}")
    for relative, kind in scanned.items():
        if relative in frozen:
            continue
        findings = [
            item
            for item in ft.file_findings(root, relative, kind, data=data.get(relative, ()))
            if not any(text in item.text for text in allowed.get(relative, ()))
        ]
        if findings and relative not in pending:
            first = findings[0]
            problems.append(
                f"{relative}:{first.line}: French text ({len(findings)} in the file), "
                f"for example {first.excerpt!r}. Translate it."
            )
        if not findings and relative in pending:
            problems.append(f"{relative}: no French text left, remove it from PENDING")
    return problems


def test_the_shipped_files_are_english_except_the_files_still_to_migrate() -> None:
    problems = audit(
        ROOT,
        pending=PENDING,
        frozen=FROZEN,
        allowed=ALLOWED_TEXT,
        data=ALLOWED_DATA,
        max_pending=MAX_PENDING,
    )

    assert not problems, "\n" + "\n".join(problems)


def test_the_pending_list_is_pinned() -> None:
    assert len(PENDING) <= MAX_PENDING


# --- The rule itself, on small trees --------------------------------------------------------


def tree(root: Path, files: dict[str, str]) -> Path:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return root


def check(
    root: Path,
    *,
    pending: tuple[str, ...] = (),
    data: dict[str, tuple[str, ...]] | None = None,
    max_pending: int = 10,
) -> list[str]:
    return audit(
        root,
        pending=frozenset(pending),
        frozen=frozenset({"src/patchwork/report/model_v2.py"}),
        allowed={"docs/guide.md": ("Vous pouvez écrire",)},
        data=data or {},
        max_pending=max_pending,
    )


def test_an_english_tree_passes(tmp_path: Path) -> None:
    root = tree(tmp_path, {"src/patchwork/cli.py": 'MESSAGE = "Report written."\n'})

    assert check(root) == []


def test_french_text_in_a_file_that_is_not_pending_is_reported(tmp_path: Path) -> None:
    root = tree(tmp_path, {"src/patchwork/cli.py": 'MESSAGE = "Rapport écrit."\n'})

    [problem] = check(root)

    assert problem.startswith("src/patchwork/cli.py:1: French text (1 in the file)")
    assert "Rapport écrit." in problem


def test_french_text_is_tolerated_in_a_pending_file(tmp_path: Path) -> None:
    root = tree(tmp_path, {"src/patchwork/cli.py": 'MESSAGE = "Rapport écrit."\n'})

    assert check(root, pending=("src/patchwork/cli.py",)) == []


def test_a_pending_file_that_is_clean_must_leave_the_list(tmp_path: Path) -> None:
    root = tree(tmp_path, {"src/patchwork/cli.py": 'MESSAGE = "Report written."\n'})

    assert check(root, pending=("src/patchwork/cli.py",)) == [
        "src/patchwork/cli.py: no French text left, remove it from PENDING"
    ]


def test_a_pending_entry_that_does_not_exist_is_reported(tmp_path: Path) -> None:
    root = tree(tmp_path, {"src/patchwork/cli.py": 'MESSAGE = "Report written."\n'})

    assert check(root, pending=("src/patchwork/gone.py",)) == [
        "src/patchwork/gone.py: listed in PENDING but it is not a scanned file"
    ]


def test_the_pending_list_cannot_grow(tmp_path: Path) -> None:
    root = tree(tmp_path, {"src/patchwork/cli.py": 'MESSAGE = "Rapport écrit."\n'})

    problems = check(root, pending=("src/patchwork/cli.py",), max_pending=0)

    assert problems == ["PENDING lists 1 files, more than the 0 allowed: it can only shrink"]


def test_a_frozen_file_keeps_its_french_text_and_cannot_be_pending(tmp_path: Path) -> None:
    root = tree(tmp_path, {"src/patchwork/report/model_v2.py": 'MESSAGE = "Rapport écrit."\n'})

    assert check(root) == []
    assert check(root, pending=("src/patchwork/report/model_v2.py",)) == [
        "src/patchwork/report/model_v2.py: a frozen file is exempt, it does not belong in PENDING"
    ]


def test_allowed_text_is_the_only_french_a_file_may_keep(tmp_path: Path) -> None:
    root = tree(tmp_path, {"docs/guide.md": "Vous pouvez écrire en français.\n"})
    assert check(root) == []

    root = tree(
        tmp_path, {"docs/guide.md": "Vous pouvez écrire en français.\nAutre texte écrit.\n"}
    )
    [problem] = check(root)
    assert problem.startswith("docs/guide.md:2: French text (1 in the file)")


TOOL = "tools/measure.py"


def check_data(tmp_path: Path, source: str, *names: str) -> list[str]:
    return check(tree(tmp_path, {TOOL: source}), data={TOOL: names or ("SAMPLE",)})


@pytest.mark.parametrize(
    "source",
    [
        'SAMPLE = "Rapport écrit."\n',
        'SAMPLE: str = "Rapport écrit."\n',
        'SAMPLE = (("a", "Rapport écrit."), ("b", f"Cible {1} vérifiée."))\n',
    ],
)
def test_allowed_data_is_exempt_by_its_exact_name(tmp_path: Path, source: str) -> None:
    assert check_data(tmp_path, source) == []

    [problem] = check(tree(tmp_path, {TOOL: source}))  # the same file without the exemption
    assert problem.startswith(f"{TOOL}:1: French text")


@pytest.mark.parametrize(
    "other",
    [
        'SAMPLES = "Fichier supprimé."',
        'sample = "Fichier supprimé."',
        '_SAMPLE = "Fichier supprimé."',
        'print("Fichier supprimé.")',
        'def show() -> str:\n    return "Fichier supprimé."',
        'class Sample:\n    text = "Fichier supprimé."',
    ],
)
def test_the_rest_of_a_file_with_allowed_data_is_still_checked(tmp_path: Path, other: str) -> None:
    [problem] = check_data(tmp_path, f'SAMPLE = "Rapport écrit."\n{other}\n')

    assert "French text (1 in the file)" in problem and "Fichier supprimé." in problem


@pytest.mark.parametrize(
    ("source", "reason"),
    [
        pytest.param('OTHER = "Report written."\n', "is not defined", id="absent"),
        pytest.param("print(SAMPLE)\n", "is not defined", id="only-read"),
        pytest.param("SAMPLE: str\n", "is not a constant defined at module level", id="no-value"),
        pytest.param(
            'SAMPLE = "Rapport écrit."\nSAMPLE = "Fichier supprimé."\n',
            "is defined 2 times at module level",
            id="twice",
        ),
        pytest.param(
            'SAMPLE = "Rapport écrit."\nSAMPLE += " (draft)"\n',
            "is also defined outside its module-level constant",
            id="extended-later",
        ),
        pytest.param(
            'SAMPLE = "Rapport écrit."\n\n\ndef show() -> None:\n    SAMPLE = "x"\n',
            "is also defined outside its module-level constant",
            id="also-in-a-function",
        ),
        pytest.param(
            'def show() -> None:\n    SAMPLE = "Report written."\n',
            "is not a constant defined at module level",
            id="only-in-a-function",
        ),
        pytest.param(
            'class Sample:\n    SAMPLE = "Report written."\n',
            "is not a constant defined at module level",
            id="only-in-a-class",
        ),
        pytest.param(
            'if True:\n    SAMPLE = "Report written."\n',
            "is not a constant defined at module level",
            id="in-a-condition",
        ),
        pytest.param(
            "def SAMPLE() -> None: ...\n",
            "is not a constant defined at module level",
            id="a-function",
        ),
        pytest.param('SAMPLE = "Report written."\n', "has no French text left", id="translated"),
    ],
)
def test_a_name_of_allowed_data_that_is_not_a_french_constant_is_reported(
    tmp_path: Path, source: str, reason: str
) -> None:
    assert check_data(tmp_path, source) == [f"{TOOL}: ALLOWED_DATA: SAMPLE {reason}"]


def test_french_text_outside_the_module_level_is_never_exempt(tmp_path: Path) -> None:
    problems = check_data(tmp_path, 'def show() -> None:\n    SAMPLE = "Rapport écrit."\n')

    assert problems[0] == f"{TOOL}: ALLOWED_DATA: SAMPLE is not a constant defined at module level"
    assert problems[1].startswith(f"{TOOL}:2: French text (1 in the file)")
    assert len(problems) == 2


@pytest.mark.parametrize(
    "name", ["tools/gone.py", "docs/guide.md", "src/patchwork/report/model_v2.py"]
)
def test_allowed_data_only_applies_to_a_scanned_module(tmp_path: Path, name: str) -> None:
    root = tree(
        tmp_path,
        {"docs/guide.md": "Guide.\n", "src/patchwork/report/model_v2.py": 'SAMPLE = "écrit"\n'},
    )

    assert check(root, data={name: ("SAMPLE",)}) == [
        f"{name}: listed in ALLOWED_DATA but it is not a scanned module"
    ]


def test_the_tests_and_the_french_documents_are_out_of_scope(tmp_path: Path) -> None:
    root = tree(
        tmp_path,
        {
            "tests/unit/test_cli.py": 'assert "Rapport écrit." in output\n',
            "README.fr.md": "Rapport écrit.\n",
            "docs/fr/scope.md": "Rapport écrit.\n",
        },
    )

    assert check(root) == []
