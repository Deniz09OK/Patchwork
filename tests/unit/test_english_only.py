"""The shipped files are in English: a ratchet that only lets the migration move forward.

The tool, its reports and its documentation are English-only (decision of 2026-12-21). The
migration is done in separate pull requests; until a file is migrated it is listed in ``PENDING``.

- A file that is not in ``PENDING`` must contain no French text.
- A file in ``PENDING`` that no longer contains French must be removed from the list.
- ``PENDING`` can only shrink: lower ``MAX_PENDING`` when removing files, never raise it.
- The frozen models and schemas of the published report versions keep their French text: they
  are byte-for-byte what 0.5.x published, and older reports must stay readable.

What is scanned (see ``french_text.ZONES``): the Python sources, the Jinja templates, the JSON
schemas, the knowledge base, ``tools/``, the demo lab, the workflows and issue templates, and the
English documents. The tests, the French documents (``*.fr.md``, ``docs/fr/``) and the code
comments and docstrings are not part of the rule. The detector is a safety net, not a proof: it can
miss a very short French text without accented letters. The translation pull requests are checked
with ``tools/compare.py``.
"""

from pathlib import Path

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
}

# Files that still contain French text, with the pull request of the migration that removes them.
# Remove a file as soon as it is migrated; never add one.
PENDING = frozenset(
    {
        # A2: report rendering
        "src/patchwork/report/html.py",
        "src/patchwork/report/view.py",
        "src/patchwork/report/templates/remediation.html.j2",
        "src/patchwork/report/templates/remediation.md.j2",
        "src/patchwork/report/templates/report.html.j2",
        "src/patchwork/report/templates/report.md.j2",
        # A3: fixed texts that end up in the report data
        "src/patchwork/fingerprint/extended.py",
        "src/patchwork/remediation/engine.py",
        "src/patchwork/report/build.py",
        "src/patchwork/report/export.py",
        "src/patchwork/report/sanitize.py",
        # A4: knowledge base
        "knowledge/README.md",
        "knowledge/components/express-lt-4-20-0.yaml",
        "knowledge/components/jquery-lt-3-5-0.yaml",
        "knowledge/config/exp-dir-listing.yaml",
        "knowledge/config/exp-git-head.yaml",
        "knowledge/config/exp-server-status.yaml",
        "knowledge/cves/cve-2018-7600.yaml",
        "knowledge/cves/cve-2020-11022.yaml",
        "knowledge/cves/cve-2021-23017.yaml",
        "knowledge/cves/cve-2021-41773.yaml",
        "knowledge/cves/cve-2024-4577.yaml",
        # A5a: CLI messages
        "src/patchwork/active.py",
        "src/patchwork/adapt.py",
        "src/patchwork/cli.py",
        "src/patchwork/report/files.py",
        "src/patchwork/safety/authorization.py",
        # A5b: messages of the lower layers
        "src/patchwork/cve/http.py",
        "src/patchwork/cve/nvd.py",
        "src/patchwork/exposure/interpret.py",
        "src/patchwork/recon/crawler.py",
        "src/patchwork/remediation/loader.py",
        "src/patchwork/remediation/schema.py",
        "src/patchwork/remediation/validate.py",
        "src/patchwork/safety/client.py",
        "src/patchwork/safety/ownership.py",
        "src/patchwork/safety/policy.py",
        "src/patchwork/safety/probes.py",
        "src/patchwork/safety/rate_limiter.py",
        "src/patchwork/safety/verification.py",
        # A6: AI layer and the fixed texts of the report format
        "src/patchwork/ai/ollama.py",
        "src/patchwork/ai/prompt.py",
        "src/patchwork/ai/provider.py",
        "src/patchwork/ai/redact.py",
        "src/patchwork/ai/service.py",
        "src/patchwork/ai/types.py",
        "src/patchwork/report/schemas/report-v4.schema.json",
        # A7: maintainer tools, workflows and the documents that quote them
        ".github/workflows/changelog.yml",
        ".github/workflows/release.yml",
        ".github/workflows/tag.yml",
        "CHANGELOG.md",
        "docs/versioning.md",
        "tools/ai_eval.py",
        "tools/changelog.py",
        "tools/check_dist.py",
        "tools/release.py",
        # A8: documents that quote the old French messages
        "docs/ai.md",
        "docs/architecture.md",
        "docs/testing.md",
    }
)
MAX_PENDING = 59


def audit(
    root: Path,
    *,
    pending: frozenset[str],
    frozen: frozenset[str],
    allowed: dict[str, tuple[str, ...]],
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
    for relative, kind in scanned.items():
        if relative in frozen:
            continue
        findings = [
            item
            for item in ft.file_findings(root, relative, kind)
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
        ROOT, pending=PENDING, frozen=FROZEN, allowed=ALLOWED_TEXT, max_pending=MAX_PENDING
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


def check(root: Path, *, pending: tuple[str, ...] = (), max_pending: int = 10) -> list[str]:
    return audit(
        root,
        pending=frozenset(pending),
        frozen=frozenset({"src/patchwork/report/model_v2.py"}),
        allowed={"docs/guide.md": ("Vous pouvez écrire",)},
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
