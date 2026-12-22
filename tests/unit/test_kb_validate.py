import os
import shutil
import subprocess
import sys
import tomllib
from datetime import date, timedelta
from pathlib import Path

import pytest

from patchwork.cve.correlate import mapped_components
from patchwork.remediation.validate import (
    STALE_AFTER_DAYS,
    main,
    validate_knowledge_base,
)
from tests.unit.kb_helpers import TODAY, component_entry, config_entry, cve_entry, write_entry

REPOSITORY = Path(__file__).parent.parent.parent
FIXTURES = Path(__file__).parent.parent / "fixtures" / "knowledge" / "valid"


def validate(root: Path, **options):
    return validate_knowledge_base(root, today=TODAY, **options)


def error_messages(root: Path, **options) -> list[str]:
    return [f"{issue.path}: {issue.message}" for issue in validate(root, **options).errors]


def test_valid_fixture_base_has_three_entries_and_no_issue() -> None:
    result = validate(FIXTURES)

    assert result.valid
    assert [item.path for item in result.entries] == [
        "components/nginx-lt-1-20-1.yaml",
        "config/hdr-test-missing.yaml",
        "cves/cve-2026-0001.yaml",
    ]
    assert result.errors == ()
    assert result.warnings == ()


def test_repository_knowledge_base_is_valid_today() -> None:
    result = validate_knowledge_base(REPOSITORY / "knowledge", today=date.today())

    assert result.errors == ()


def test_empty_base_with_only_placeholders_is_valid(tmp_path: Path) -> None:
    for folder in ("config", "cves", "components"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / ".gitkeep").touch()
    (tmp_path / "README.md").write_text("Documentation", encoding="utf-8")

    result = validate(tmp_path)

    assert result.valid
    assert result.entries == ()


def test_missing_root_is_an_error(tmp_path: Path) -> None:
    assert error_messages(tmp_path / "absent") == [
        f"{(tmp_path / 'absent').as_posix()}: directory not found"
    ]


def test_misplaced_or_misnamed_files_are_errors(tmp_path: Path) -> None:
    write_entry(tmp_path, "cves", cve_entry(), "mauvais-nom.yaml")
    write_entry(tmp_path, "inconnu", cve_entry(id="CVE-2026-0002"))
    write_entry(tmp_path, "cves/sous-dossier", cve_entry(id="CVE-2026-0003"))
    (tmp_path / "racine.yaml").write_text("kind: cve\n", encoding="utf-8")
    (tmp_path / "cves" / "ancienne.yml").write_text("kind: cve\n", encoding="utf-8")

    found = error_messages(tmp_path)

    assert any("cves/mauvais-nom.yaml" in line and "cve-2026-0001.yaml" in line for line in found)
    assert any(
        line.startswith("inconnu/cve-2026-0002.yaml") and "unexpected location" in line
        for line in found
    )
    assert any("sous-dossier" in line and "unexpected location" in line for line in found)
    assert any(line.startswith("racine.yaml") and "unexpected location" in line for line in found)
    assert any("ancienne.yml" in line and ".yaml" in line for line in found)


def test_kind_must_match_its_directory(tmp_path: Path) -> None:
    write_entry(tmp_path, "config", cve_entry())

    found = error_messages(tmp_path)

    assert any('of type "cve" must be in the directory cves/' in line for line in found)


def test_unrelated_files_are_ignored(tmp_path: Path) -> None:
    write_entry(tmp_path, "cves", cve_entry())
    (tmp_path / "cves" / "notes.txt").write_text("brouillon", encoding="utf-8")
    (tmp_path / "cves" / ".gitkeep").touch()

    assert validate(tmp_path).valid


def test_invalid_files_report_every_problem_and_do_not_hide_the_others(tmp_path: Path) -> None:
    write_entry(tmp_path, "cves", cve_entry(typo="x", references=["http://example.com"]))
    write_entry(tmp_path, "cves", cve_entry(id="CVE-2026-0002", steps=[]))
    write_entry(tmp_path, "cves", cve_entry(id="CVE-2026-0003"))

    result = validate(tmp_path)

    assert not result.valid
    assert [item.path for item in result.entries] == ["cves/cve-2026-0003.yaml"]
    paths = {issue.path for issue in result.errors}
    assert paths == {"cves/cve-2026-0001.yaml", "cves/cve-2026-0002.yaml"}
    assert len([i for i in result.errors if i.path == "cves/cve-2026-0001.yaml"]) >= 2


def test_future_last_reviewed_is_an_error(tmp_path: Path) -> None:
    write_entry(tmp_path, "cves", cve_entry(last_reviewed=TODAY + timedelta(days=1)))

    assert any("last_reviewed is in the future" in line for line in error_messages(tmp_path))


def test_stale_entries_only_produce_a_warning_at_the_threshold(tmp_path: Path) -> None:
    write_entry(
        tmp_path, "cves", cve_entry(id="CVE-2026-0001", last_reviewed=TODAY - timedelta(days=365))
    )
    write_entry(
        tmp_path, "cves", cve_entry(id="CVE-2026-0002", last_reviewed=TODAY - timedelta(days=366))
    )

    result = validate(tmp_path)

    assert result.valid
    assert STALE_AFTER_DAYS == 365
    assert [issue.path for issue in result.warnings] == ["cves/cve-2026-0002.yaml"]
    assert "366 days" in result.warnings[0].message
    assert "2025-12-04" in result.warnings[0].message


def test_stale_threshold_is_configurable(tmp_path: Path) -> None:
    write_entry(tmp_path, "cves", cve_entry(last_reviewed=TODAY - timedelta(days=40)))

    assert validate(tmp_path).warnings == ()
    assert len(validate(tmp_path, max_age_days=30).warnings) == 1


def test_unknown_components_are_errors(tmp_path: Path) -> None:
    write_entry(
        tmp_path,
        "components",
        component_entry(id="ngnix-lt-1-20-1", component="ngnix"),
    )
    write_entry(
        tmp_path,
        "cves",
        cve_entry(fixed_in=[{"component": "ngnix", "version": "1.20.1"}]),
    )

    found = error_messages(tmp_path)

    assert len([line for line in found if "unknown component: 'ngnix'" in line]) == 2
    assert all("nginx" in line for line in found if "unknown component" in line)


def test_known_components_can_be_overridden(tmp_path: Path) -> None:
    write_entry(
        tmp_path, "components", component_entry(id="foo-lt-1", component="foo", fixed_in="1.20.1")
    )

    assert not validate(tmp_path).valid
    assert validate(tmp_path, known_components=frozenset({"foo"})).valid


def test_every_mapped_component_is_a_valid_component_name() -> None:
    assert mapped_components() >= {
        "nginx", "apache", "php", "python", "express", "wordpress", "drupal", "jquery",
    }  # fmt: skip


def test_identifiers_are_unique_across_the_whole_base(tmp_path: Path) -> None:
    write_entry(tmp_path, "config", config_entry(id="HDR-A-B"))
    write_entry(tmp_path, "components", config_entry(id="HDR-A-B"), "hdr-a-b.yaml")

    found = error_messages(tmp_path)

    assert any(
        line.startswith("config/hdr-a-b.yaml") and "already used by components/hdr-a-b.yaml" in line
        for line in found
    )


def test_results_do_not_depend_on_creation_order(tmp_path: Path) -> None:
    entries = [
        ("cves", cve_entry(id="CVE-2026-0002", typo="a")),
        ("cves", cve_entry(id="CVE-2026-0001", typo="b")),
        ("components", component_entry(fixed_in="1.19.0")),
    ]
    first, second = tmp_path / "first", tmp_path / "second"
    for directory, entry in entries:
        write_entry(first, directory, entry)
    for directory, entry in reversed(entries):
        write_entry(second, directory, entry)

    assert validate(first).errors == validate(second).errors
    assert validate(first).errors == tuple(
        sorted(validate(first).errors, key=lambda i: (i.path, i.message))
    )


# --- Commande de validation ------------------------------------------------------------------


def test_command_succeeds_on_a_valid_base(capsys) -> None:
    code = main([str(FIXTURES)], today=TODAY)

    captured = capsys.readouterr()
    assert code == 0
    assert "Valid remediation knowledge base: 3 entry(ies)." in captured.out
    assert captured.err == ""


def test_command_fails_on_an_invalid_base_and_lists_errors(tmp_path: Path, capsys) -> None:
    write_entry(tmp_path, "cves", cve_entry(references=["http://example.com"]))

    code = main([str(tmp_path)], today=TODAY)

    captured = capsys.readouterr()
    assert code == 1
    assert "Error: cves/cve-2026-0001.yaml: references: only https:// URLs" in captured.err
    assert "Invalid remediation knowledge base: 1 error(s)." in captured.err
    assert captured.out == ""


def test_command_prints_warnings_without_failing(tmp_path: Path, capsys) -> None:
    write_entry(tmp_path, "cves", cve_entry(last_reviewed=date(2024, 1, 1)))

    code = main([str(tmp_path)], today=TODAY)

    captured = capsys.readouterr()
    assert code == 0
    assert "Warning: cves/cve-2026-0001.yaml: entry not reviewed for" in captured.err
    assert "Valid remediation knowledge base: 1 entry(ies)" in captured.out


def test_command_max_age_option(tmp_path: Path, capsys) -> None:
    write_entry(tmp_path, "cves", cve_entry(last_reviewed=TODAY - timedelta(days=40)))

    assert main([str(tmp_path), "--max-age-days", "30"], today=TODAY) == 0
    assert (
        "Warning: cves/cve-2026-0001.yaml: entry not reviewed for 40 days"
        in capsys.readouterr().err
    )


def test_command_uses_the_default_base_and_the_real_date(capsys) -> None:
    assert main([]) == 0
    assert "Valid remediation knowledge base" in capsys.readouterr().out


def test_command_usage_error_exits_with_2() -> None:
    with pytest.raises(SystemExit) as error:
        main(["--inconnue"])

    assert error.value.code == 2


def test_command_runs_as_a_module(tmp_path: Path) -> None:
    shutil.copytree(FIXTURES, tmp_path / "base")
    valid = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "patchwork.remediation.validate", str(tmp_path / "base")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
    )
    (tmp_path / "base" / "cves" / "cve-2026-0001.yaml").write_text("kind: cve\n", encoding="utf-8")
    invalid = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "patchwork.remediation.validate", str(tmp_path / "base")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
    )

    assert valid.returncode == 0
    assert "Valid remediation knowledge base: 3 entry(ies)" in valid.stdout
    assert invalid.returncode == 1
    assert "Error: cves/cve-2026-0001.yaml" in invalid.stderr


# --- Packaging et CI ------------------------------------------------------------------------


def test_knowledge_directory_is_shipped_with_the_wheel() -> None:
    config = tomllib.loads((REPOSITORY / "pyproject.toml").read_text(encoding="utf-8"))

    wheel = config["tool"]["hatch"]["build"]["targets"]["wheel"]
    assert wheel["force-include"] == {"knowledge": "patchwork/knowledge"}
    assert (REPOSITORY / "knowledge").is_dir()


def test_runtime_and_typing_dependencies_are_declared() -> None:
    config = tomllib.loads((REPOSITORY / "pyproject.toml").read_text(encoding="utf-8"))

    assert any(item.startswith("pyyaml") for item in config["project"]["dependencies"])
    assert any(item.startswith("types-pyyaml") for item in config["dependency-groups"]["dev"])


def test_ci_validates_the_knowledge_base() -> None:
    workflow = (REPOSITORY / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

    assert "python -m patchwork.remediation.validate" in workflow


def test_entries_with_a_cross_check_problem_are_not_exposed(tmp_path: Path) -> None:
    write_entry(tmp_path, "cves", cve_entry())
    write_entry(tmp_path, "config", cve_entry(id="CVE-2026-0002"))

    result = validate(tmp_path)

    assert not result.valid
    assert [item.path for item in result.entries] == ["cves/cve-2026-0001.yaml"]
