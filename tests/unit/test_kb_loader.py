import os
import re
from pathlib import Path

import pytest

from patchwork.remediation import loader
from patchwork.remediation.loader import (
    MAX_FILE_BYTES,
    KnowledgeFileError,
    default_knowledge_root,
    load_entry_file,
)
from patchwork.remediation.schema import ComponentEntry, CVEEntry
from tests.unit.kb_helpers import component_entry, cve_entry, without, write_entry

FIXTURES = Path(__file__).parent.parent / "fixtures" / "knowledge" / "valid"


def messages(path: Path) -> list[str]:
    with pytest.raises(KnowledgeFileError) as error:
        load_entry_file(path)
    return error.value.messages


def write_text(tmp_path: Path, text: str, name: str = "entry.yaml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_loads_the_valid_fixtures() -> None:
    assert isinstance(load_entry_file(FIXTURES / "cves/cve-2026-0001.yaml"), CVEEntry)
    entry = load_entry_file(FIXTURES / "components/nginx-lt-1-20-1.yaml")
    assert isinstance(entry, ComponentEntry)
    assert entry.backport_risk is True
    assert entry.affected.version_end_excluding == "1.20.1"


def test_loads_an_entry_written_by_the_helpers(tmp_path: Path) -> None:
    path = write_entry(tmp_path, "cves", cve_entry())

    assert load_entry_file(path).id == "CVE-2026-0001"


def test_duplicate_keys_are_rejected(tmp_path: Path) -> None:
    path = write_text(
        tmp_path,
        "kind: cve\nid: CVE-2026-0001\nid: CVE-2026-0002\n",
    )

    found = messages(path)

    assert len(found) == 1
    assert found == ["invalid YAML: duplicate key: 'id' (line 3, column 1)"]


def test_anchors_and_aliases_are_rejected(tmp_path: Path) -> None:
    aliased = write_text(
        tmp_path,
        "steps: &etapes [a]\nother: *etapes\n",
        "aliased.yaml",
    )
    anchored = write_text(tmp_path, "steps: &etapes [a]\n", "anchored.yaml")

    assert "YAML anchors are forbidden" in messages(aliased)[0]
    assert "YAML anchors are forbidden" in messages(anchored)[0]


def test_merge_keys_are_rejected(tmp_path: Path) -> None:
    path = write_text(tmp_path, "base: &b {a: 1}\nderived:\n  <<: *b\n")

    assert messages(path)


def test_python_object_tags_are_not_constructed(tmp_path: Path) -> None:
    path = write_text(tmp_path, "kind: !!python/object/apply:os.getcwd []\n")

    assert "invalid YAML" in messages(path)[0]


def test_multiple_documents_are_rejected(tmp_path: Path) -> None:
    path = write_text(tmp_path, "kind: cve\n---\nkind: cve\n")

    assert "invalid YAML" in messages(path)[0]


@pytest.mark.parametrize("text", ["", "- a\n- b\n", "juste du texte\n", "42\n"])
def test_document_must_be_a_mapping(tmp_path: Path, text: str) -> None:
    assert "the document must be a YAML object" in messages(write_text(tmp_path, text))[0]


def test_syntax_errors_report_the_position(tmp_path: Path) -> None:
    found = messages(write_text(tmp_path, "kind: cve\nsteps: [a, b\nid: x\n"))

    assert len(found) == 1
    assert re.fullmatch(r"invalid YAML: .+ \(line \d+, column \d+\)", found[0])


def test_bom_and_invalid_utf8_are_rejected(tmp_path: Path) -> None:
    bom = tmp_path / "bom.yaml"
    bom.write_bytes(b"\xef\xbb\xbfkind: cve\n")
    latin1 = tmp_path / "latin1.yaml"
    latin1.write_bytes("titre: é".encode("latin-1"))

    assert "must not start with a BOM" in messages(bom)[0]
    assert "must be encoded in UTF-8" in messages(latin1)[0]


def test_oversized_files_are_rejected_before_parsing(tmp_path: Path) -> None:
    path = write_text(tmp_path, "a: " + "x" * MAX_FILE_BYTES + "\n")

    assert "file too large" in messages(path)[0]


def test_symbolic_links_are_rejected(tmp_path: Path) -> None:
    target = write_entry(tmp_path, "cves", cve_entry())
    link = tmp_path / "lien.yaml"
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("liens symboliques indisponibles sur ce poste")

    assert "symbolic links are forbidden" in messages(link)[0]


def test_unreadable_path_is_a_clean_error(tmp_path: Path) -> None:
    assert "cannot be read" in messages(tmp_path / "absent.yaml")[0]
    directory = tmp_path / "dossier.yaml"
    directory.mkdir()
    assert "cannot be read" in messages(directory)[0]


def test_schema_errors_are_translated_and_sorted(tmp_path: Path) -> None:
    invalid = without(cve_entry(typo="x", severity="catastrophique"), "references")
    path = write_text(tmp_path, __import__("yaml").safe_dump(invalid))

    found = messages(path)

    assert found == sorted(found)
    assert "references: required field missing" in found
    assert "typo: unknown field" in found
    assert "severity: value not allowed" in found
    assert not any("Field required" in line for line in found)


def test_custom_validator_messages_lose_the_pydantic_prefix(tmp_path: Path) -> None:
    path = write_entry(tmp_path, "components", component_entry(fixed_in="1.19.0"))

    found = messages(path)

    assert any("fixed_in must not belong" in line for line in found)
    assert not any("Value error" in line for line in found)


@pytest.mark.parametrize(
    ("cves", "message"),
    [
        (None, "cves: required field missing"),
        ([], "cves: not enough items"),
        (["CVE-2026-0001", "cve-2026-0002"], "cves.1: invalid format"),
        (["CVE-2026-0001", "CVE-2026-0001"], "cves: CVE-2026-0001 is there twice"),
        (
            ["CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0002"],
            "cves: the list must be sorted: CVE-2026-0002 comes before CVE-2026-0003",
        ),
    ],
    ids=["missing", "empty", "bad number", "twice", "not sorted"],
)
def test_a_bad_list_of_cves_says_what_to_correct(
    tmp_path: Path, cves: list[str] | None, message: str
) -> None:
    entry = without(component_entry(), "cves") if cves is None else component_entry(cves=cves)
    path = write_entry(tmp_path, "components", entry)

    assert messages(path) == [message]


@pytest.mark.parametrize(
    ("versions", "message"),
    [
        (["1.18.5", "1.17.9"], "also_fixed_in: the list must be sorted: 1.17.9 comes before 1.18"),
        (["1.9.5", "1.10.1", "1.10.2"], "also_fixed_in: 1.10.1 and 1.10.2 are in the same branch"),
        (["1.18.5", "1.18.5"], "also_fixed_in: 1.18.5 and 1.18.5 are in the same branch"),
        (["1.18", "1.18.5"], "also_fixed_in: 1.18 and 1.18.5 are in the same branch"),
        (["1.0.9"], "also_fixed_in: 1.0.9 is not in the affected version range"),
        (["1.20.5"], "also_fixed_in: 1.20.5 is not in the affected version range"),
        (["1.20"], "also_fixed_in: 1.20 is in the branch of fixed_in"),
        (["soon"], "also_fixed_in: invalid version: 'soon'"),
    ],
)
def test_a_bad_list_of_older_branches_says_what_to_correct(
    tmp_path: Path, versions: list[str], message: str
) -> None:
    affected = {"version_start_including": "1.1.0", "version_end_excluding": "1.20.1"}
    entry = component_entry(affected=affected, also_fixed_in=versions)
    found = messages(write_entry(tmp_path, "components", entry))

    assert len(found) == 1 and message in found[0]


def test_unknown_or_missing_kind_is_reported_with_our_own_message(tmp_path: Path) -> None:
    unknown = write_entry(tmp_path, "cves", cve_entry(kind="cwe"), "unknown.yaml")
    missing = write_entry(tmp_path, "cves", without(cve_entry(), "kind"), "missing.yaml")

    assert "unknown entry type (kind)" in messages(unknown)[0]
    assert 'required field "kind" missing' in messages(missing)[0]


def test_default_root_is_the_repository_knowledge_directory() -> None:
    root = default_knowledge_root()

    assert root.name == "knowledge"
    assert (root / "components").is_dir()
    assert (root / "cves").is_dir()
    assert (root / "config").is_dir()


def test_default_root_prefers_the_packaged_base(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "knowledge").mkdir()
    monkeypatch.setattr(loader.importlib.resources, "files", lambda package: tmp_path)

    assert default_knowledge_root() == tmp_path / "knowledge"


def test_unhashable_keys_are_a_yaml_error(tmp_path: Path) -> None:
    assert "invalid YAML" in messages(write_text(tmp_path, "[a, b]: c\n"))[0]


def test_yaml_errors_without_position_are_still_described() -> None:
    assert loader._yaml_message(loader.yaml.YAMLError("boom")) == "boom"
