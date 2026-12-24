"""Entrée automatique du journal des modifications : analyse du titre, insertion et garde-fous."""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).parent.parent.parent
TOOL = ROOT / "tools" / "changelog.py"

CHANGELOG = """\
# Journal

Intro.

## [Unreleased]

### Added

- Première entrée,
  sur deux lignes.

### Changed

- Autre entrée.

## [0.4.0] - 2026-12-14

### Added

- Ancienne entrée.
"""
EMPTY = "# Journal\n\n## [Unreleased]\n\n## [0.4.0] - 2026-12-14\n\n### Added\n\n- Ancienne.\n"
ONLY_MODIFIED = (
    "# Journal\n\n## [Unreleased]\n\n### Changed\n\n- Autre.\n\n## [0.4.0] - 2026-12-14\n"
)


@pytest.fixture(scope="module")
def tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("changelog_tool", TOOL)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["changelog_tool"] = module
    spec.loader.exec_module(module)
    return module


def decide(
    tool: ModuleType,
    message: str,
    parents: int = 1,
    before: str = CHANGELOG,
    after: str | None = None,
) -> object:
    return tool.decide(message, parents, before, before if after is None else after)


# --- Types et sous-sections ---


@pytest.mark.parametrize(
    ("kind", "section"),
    [("feat", "Added"), ("fix", "Fixed"), ("refactor", "Changed"), ("perf", "Changed")],
)
def test_each_type_goes_to_its_subsection(tool: ModuleType, kind: str, section: str) -> None:
    decision = decide(tool, f"{kind}: décrit le changement (#12)")

    assert (decision.action, decision.section) == ("add", section)
    assert decision.entry == "- Décrit le changement (#12)"


def test_the_scope_and_the_type_are_dropped_and_the_pull_request_number_is_kept(
    tool: ModuleType,
) -> None:
    decision = decide(tool, "feat(ai): reprise d'une campagne interrompue (--resume) (#51)")

    assert decision.entry == "- Reprise d'une campagne interrompue (--resume) (#51)"


@pytest.mark.parametrize(
    "message",
    [
        "feat!: change le format (#1)",
        "fix(api)!: change le code de sortie (#1)",
        "refactor(cli)!: renomme une option (#1)",
        "feat: change le format (#1)\n\nBREAKING CHANGE: le format change",
        "fix: corrige (#1)\n\nBREAKING-CHANGE: le code de sortie change",
    ],
)
def test_a_breaking_change_goes_to_modified_with_the_prefix(tool: ModuleType, message: str) -> None:
    decision = decide(tool, message)

    assert decision.action == "add" and decision.section == "Changed"
    assert decision.entry.startswith("- **Breaking**: ")
    assert decision.entry.endswith("(#1)")


def test_a_body_that_only_mentions_breaking_change_in_prose_is_not_a_break(
    tool: ModuleType,
) -> None:
    decision = decide(tool, "fix: corrige (#1)\n\nCe n'est pas un BREAKING CHANGE du tout.")

    assert decision.section == "Fixed" and "Breaking" not in decision.entry


@pytest.mark.parametrize(
    "message",
    ["Mise à jour du truc", "feat:sans espace", "feat: ", "Feat: majuscule", "feat(: x", "", "fix"],
)
def test_a_title_that_is_not_conventional_gives_a_warning_and_no_entry(
    tool: ModuleType, message: str
) -> None:
    decision = decide(tool, message)

    assert decision.action == "warn" and decision.entry == ""
    assert decision.reason.startswith("The title does not follow the Conventional Commits format")


@pytest.mark.parametrize("kind", ["docs", "test", "ci", "chore", "style", "build"])
def test_types_without_an_entry_do_nothing(tool: ModuleType, kind: str) -> None:
    decision = decide(tool, f"{kind}(x): quelque chose (#3)")

    assert decision.action == "skip" and decision.entry == ""


@pytest.mark.parametrize(
    ("message", "parents"),
    [
        ("docs(changelog): record 1a2b3c4", 1),
        ("chore(release): prepare version 0.5.0 (#60)", 1),
        ("feat: x (#1)", 2),
        ("Merge pull request #58 from Deniz09OK/develop\n\nchore(release): publie", 1),
        ("Merge branch 'main' into develop", 1),
    ],
)
def test_the_workflow_own_commits_releases_and_merges_are_ignored(
    tool: ModuleType, message: str, parents: int
) -> None:
    decision = decide(tool, message, parents=parents)

    assert decision.action == "skip"


def test_a_pull_request_that_already_wrote_the_entry_adds_nothing(tool: ModuleType) -> None:
    after = CHANGELOG.replace("- Autre entrée.", "- Autre entrée.\n- Écrite par la PR (#9).")

    decision = decide(tool, "feat: x (#9)", before=CHANGELOG, after=after)

    assert decision.action == "skip"
    assert decision.reason == 'The PR already changed the "Unreleased" section: no entry.'


def test_a_change_outside_the_unreleased_section_does_not_count_as_written(
    tool: ModuleType,
) -> None:
    after = CHANGELOG.replace("Ancienne entrée.", "Ancienne entrée corrigée.")

    assert decide(tool, "feat: x (#9)", before=CHANGELOG, after=after).action == "add"


def test_a_commit_without_parent_compares_against_an_empty_file(tool: ModuleType) -> None:
    decision = tool.decide("feat: x (#9)", 0, "", CHANGELOG)

    assert decision.action == "skip"


# --- Insertion ---


def test_an_entry_is_appended_after_the_last_entry_of_an_existing_subsection(
    tool: ModuleType,
) -> None:
    result = tool.add_entry(CHANGELOG, "Added", "- Nouvelle (#7)")

    assert result == CHANGELOG.replace(
        "  sur deux lignes.\n", "  sur deux lignes.\n- Nouvelle (#7)\n"
    )


def test_a_missing_subsection_is_created_in_the_file_order(tool: ModuleType) -> None:
    result = tool.add_entry(CHANGELOG, "Fixed", "- Correction (#7)")

    assert "- Autre entrée.\n\n### Fixed\n\n- Correction (#7)\n\n## [0.4.0]" in result
    inserted = tool.add_entry(ONLY_MODIFIED, "Added", "- Ajout (#7)")
    assert "## [Unreleased]\n\n### Added\n\n- Ajout (#7)\n\n### Changed\n\n- Autre." in inserted


def test_an_empty_unreleased_section_receives_the_subsection(tool: ModuleType) -> None:
    result = tool.add_entry(EMPTY, "Added", "- Ajout (#7)")

    assert result == EMPTY.replace(
        "## [Unreleased]\n\n", "## [Unreleased]\n\n### Added\n\n- Ajout (#7)\n\n"
    )


def test_nothing_outside_the_unreleased_section_changes(tool: ModuleType) -> None:
    result = tool.add_entry(CHANGELOG, "Fixed", "- Correction (#7)")

    head, _, _ = CHANGELOG.partition("## [Unreleased]")
    tail = CHANGELOG[CHANGELOG.index("## [0.4.0]") :]
    assert result.startswith(head) and result.endswith(tail)


def test_crlf_line_endings_are_preserved_and_never_mixed(tool: ModuleType) -> None:
    crlf = CHANGELOG.replace("\n", "\r\n")

    result = tool.add_entry(crlf, "Fixed", "- Correction (#7)")

    assert result.count("\n") == result.count("\r\n")
    assert "### Fixed\r\n\r\n- Correction (#7)\r\n" in result


def test_the_same_entry_is_never_added_twice(tool: ModuleType) -> None:
    once = tool.add_entry(CHANGELOG, "Fixed", "- Correction (#7)")

    assert tool.add_entry(once, "Fixed", "- Correction (#7)") == once


def test_a_file_without_the_unreleased_section_is_refused(tool: ModuleType) -> None:
    with pytest.raises(tool.ChangelogError, match=r'^Section "## \[Unreleased\]" not found'):
        tool.add_entry("# Journal\n\n## [0.4.0] - 2026-12-14\n", "Added", "- x")


def test_the_former_french_heading_is_no_longer_recognized(tool: ModuleType) -> None:
    former = CHANGELOG.replace("## [Unreleased]", "## [Non publié]")

    assert tool.unreleased(former) is None
    with pytest.raises(tool.ChangelogError, match=r'^Section "## \[Unreleased\]" not found'):
        tool.add_entry(former, "Added", "- Nouvelle (#7)")
    with pytest.raises(tool.ChangelogError, match=r'^Section "## \[Unreleased\]" not found'):
        tool.verify(former, CHANGELOG, ["CHANGELOG.md"])


def test_a_ci_title_that_renames_the_heading_is_skipped_without_error(tool: ModuleType) -> None:
    former = CHANGELOG.replace("## [Unreleased]", "## [Non publié]")

    decision = decide(
        tool, "ci: switch the changelog and release texts to English (#81)", before=former
    )

    assert decision.action == "skip"
    assert decision.reason == "Commit type without a changelog entry."


def test_an_unknown_subsection_is_never_reordered(tool: ModuleType) -> None:
    text = CHANGELOG.replace("### Changed", "### Security")

    result = tool.add_entry(text, "Fixed", "- Correction (#7)")

    assert result.index("### Fixed") < result.index("### Security")
    assert tool.verify(text, result, ["CHANGELOG.md"]) is None


# --- Garde-fous avant commit ---


def test_a_valid_insertion_passes_every_guard(tool: ModuleType) -> None:
    for section in ("Added", "Fixed"):
        new = tool.add_entry(CHANGELOG, section, "- Nouvelle (#7)")
        assert tool.verify(CHANGELOG, new, ["CHANGELOG.md"]) is None
    assert tool.verify(EMPTY, tool.add_entry(EMPTY, "Added", "- x (#7)"), ["CHANGELOG.md"]) is None


@pytest.mark.parametrize(
    "names", [["CHANGELOG.md", "pyproject.toml"], ["README.md"], [], ["changelog.md"]]
)
def test_guard_only_the_changelog_may_change(tool: ModuleType, names: list[str]) -> None:
    new = tool.add_entry(CHANGELOG, "Added", "- Nouvelle (#7)")

    with pytest.raises(tool.ChangelogError, match=r"^Only CHANGELOG\.md may be changed\.$"):
        tool.verify(CHANGELOG, new, names)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda text: text.replace("Intro.", "Intro modifiée."),
        lambda text: text.replace("Ancienne entrée.", "Ancienne entrée modifiée."),
        lambda text: text.replace("## [0.4.0] - 2026-12-14", "## [0.4.0] - 2026-12-15"),
        lambda text: text + "\n- Ajout hors section.\n",
    ],
)
def test_guard_nothing_outside_the_unreleased_section_may_change(
    tool: ModuleType, mutation: object
) -> None:
    new = mutation(tool.add_entry(CHANGELOG, "Added", "- Nouvelle (#7)"))

    with pytest.raises(tool.ChangelogError, match='^The file was changed outside "Unreleased"'):
        tool.verify(CHANGELOG, new, ["CHANGELOG.md"])


def test_guard_no_line_may_be_removed_or_rewritten(tool: ModuleType) -> None:
    removed = CHANGELOG.replace("- Autre entrée.\n", "")
    rewritten = tool.add_entry(CHANGELOG, "Added", "- Nouvelle (#7)").replace(
        "- Autre entrée.", "- Autre entrée réécrite."
    )

    for new in (removed, rewritten):
        with pytest.raises(
            tool.ChangelogError, match='^A line of "Unreleased" was removed or changed'
        ):
            tool.verify(CHANGELOG, new, ["CHANGELOG.md"])


def test_guard_exactly_one_entry_may_be_added(tool: ModuleType) -> None:
    two = tool.add_entry(tool.add_entry(CHANGELOG, "Added", "- Une (#7)"), "Added", "- Deux (#8)")
    none = CHANGELOG + ""
    heading_only = CHANGELOG.replace("## [0.4.0]", "### Fixed\n\n## [0.4.0]")

    for new in (two, none, heading_only):
        with pytest.raises(tool.ChangelogError, match="^Exactly one entry must be added"):
            tool.verify(CHANGELOG, new, ["CHANGELOG.md"])


def test_guard_the_added_line_must_be_a_list_item(tool: ModuleType) -> None:
    new = CHANGELOG.replace("- Autre entrée.\n", "- Autre entrée.\n## [9.9.9] - 2026-01-01\n")

    with pytest.raises(tool.ChangelogError):
        tool.verify(CHANGELOG, new, ["CHANGELOG.md"])


# --- Aucune injection ---


@pytest.mark.parametrize(
    "message",
    [
        "feat: a\n## [9.9.9] - 2026-01-01\n- Faux",
        "feat: a\r\n- Faux",
        "feat: a\r## [9.9.9]",
        "feat: a ## [9.9.9]",
        "feat: a\x00\x1b[31mrouge\x07",
        "feat: `$(touch /tmp/x)` ${{ secrets.TOKEN }} ::set-output name=x::y",
        "feat: <img src=x onerror=alert(1)> [lien](javascript:alert(1))",
        "fix: ## titre\n\nBREAKING CHANGE: x",
    ],
)
def test_a_hostile_title_produces_one_single_clean_list_line(
    tool: ModuleType, message: str
) -> None:
    decision = decide(tool, message)

    assert decision.action == "add"
    entry = decision.entry
    assert entry.startswith("- ") and len(entry.splitlines()) == 1
    assert not any(ord(char) < 32 or ord(char) in (0x7F, 0x2028, 0x2029) for char in entry)
    new = tool.add_entry(CHANGELOG, decision.section, entry)
    assert tool.verify(CHANGELOG, new, ["CHANGELOG.md"]) is None
    assert new.count("## [") == CHANGELOG.count("## [")


def test_untrusted_text_never_reaches_the_workflow_command_channel(
    tool: ModuleType, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    message = tmp_path / "message.txt"
    message.write_text("feat: ::error::pirate\n\n::set-output name=a::b", encoding="utf-8")
    files = {name: tmp_path / name for name in ("before.md", "after.md", "output")}
    files["before.md"].write_text(CHANGELOG, encoding="utf-8")
    files["after.md"].write_text(CHANGELOG, encoding="utf-8")

    code = tool.main(
        [
            "decide",
            "--message",
            str(message),
            "--parents",
            "1",
            "--before",
            str(files["before.md"]),
            "--after",
            str(files["after.md"]),
            "--output",
            str(files["output"]),
        ]
    )

    out = capsys.readouterr().out
    assert code == 0
    assert files["output"].read_text(encoding="utf-8") == "action=add\n"
    assert not any(line.startswith("::") for line in out.splitlines())


# --- Ligne de commande ---


def test_the_command_line_decides_applies_and_verifies(
    tool: ModuleType, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    (tmp_path / "CHANGELOG.md").write_bytes(CHANGELOG.encode())
    (tmp_path / "message.txt").write_text("fix(core): corrige un cas limite (#8)\n", "utf-8")

    assert (
        tool.main(
            [
                "apply",
                "--message",
                str(tmp_path / "message.txt"),
                "--changelog",
                str(tmp_path / "CHANGELOG.md"),
            ]
        )
        == 0
    )
    new = (tmp_path / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "### Fixed\n\n- Corrige un cas limite (#8)\n" in new
    (tmp_path / "old.md").write_bytes(CHANGELOG.encode())
    (tmp_path / "names.txt").write_text("CHANGELOG.md\n", "utf-8")
    assert (
        tool.main(
            [
                "verify",
                "--old",
                str(tmp_path / "old.md"),
                "--new",
                str(tmp_path / "CHANGELOG.md"),
                "--names",
                str(tmp_path / "names.txt"),
            ]
        )
        == 0
    )
    (tmp_path / "names.txt").write_text("CHANGELOG.md\nsrc/x.py\n", "utf-8")
    capsys.readouterr()
    assert (
        tool.main(
            [
                "verify",
                "--old",
                str(tmp_path / "old.md"),
                "--new",
                str(tmp_path / "CHANGELOG.md"),
                "--names",
                str(tmp_path / "names.txt"),
            ]
        )
        == 1
    )
    assert capsys.readouterr().err == "Error: Only CHANGELOG.md may be changed.\n"


def test_a_non_conventional_title_warns_and_still_succeeds(
    tool: ModuleType, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    (tmp_path / "m").write_text("titre libre sans type", "utf-8")
    (tmp_path / "c").write_text(CHANGELOG, "utf-8")
    (tmp_path / "o").write_text("", "utf-8")

    code = tool.main(
        [
            "decide",
            "--message",
            str(tmp_path / "m"),
            "--parents",
            "1",
            "--before",
            str(tmp_path / "c"),
            "--after",
            str(tmp_path / "c"),
            "--output",
            str(tmp_path / "o"),
        ]
    )

    assert code == 0
    assert "\n::warning::The title does not follow the Conventional" in capsys.readouterr().out
    assert (tmp_path / "o").read_text("utf-8") == "action=warn\n"


def test_apply_refuses_a_message_that_has_no_entry(tool: ModuleType, tmp_path: Path) -> None:
    (tmp_path / "m").write_text("docs: x", "utf-8")
    (tmp_path / "c").write_bytes(CHANGELOG.encode())

    assert (
        tool.main(["apply", "--message", str(tmp_path / "m"), "--changelog", str(tmp_path / "c")])
        == 1
    )
    assert (tmp_path / "c").read_bytes() == CHANGELOG.encode()


def test_the_commit_message_checks_the_short_sha(tool: ModuleType) -> None:
    assert tool.commit_message("1a2b3c4") == "docs(changelog): record 1a2b3c4"
    for bad in ("", "xyz", "1a2b3c4\n--amend", "1a2b3c", "G" * 7):
        with pytest.raises(tool.ChangelogError):
            tool.commit_message(bad)
