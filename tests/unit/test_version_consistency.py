"""Une seule source de version : pyproject.toml. Tout le reste la lit, rien n'est dupliqué."""

import ast
import importlib
import importlib.metadata
import json
import tomllib
from pathlib import Path

import pytest
from typer.testing import CliRunner

import patchwork
from patchwork.__main__ import main
from patchwork.cli import app
from patchwork.config import ScanLimits
from patchwork.recon.crawler import CrawlResult
from patchwork.remediation.engine import RemediationEngine
from patchwork.report.build import build_report
from patchwork.report.export import render_json
from patchwork.safety.client import USER_AGENT

ROOT = Path(__file__).parent.parent.parent
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
PYPROJECT_VERSION = PROJECT["version"]
DISTRIBUTION = PROJECT["name"]
SYNC_HINT = "Relancer « uv sync » si pyproject.toml vient de changer."


def test_the_distribution_is_renamed_but_the_command_and_the_import_are_not() -> None:
    # « patchwork » est pris sur PyPI par un autre projet : seule la distribution change de nom.
    assert DISTRIBUTION == "patchwork-scan"
    assert list(PROJECT["scripts"]) == ["patchwork", DISTRIBUTION]
    assert importlib.import_module("patchwork") is patchwork


@pytest.mark.parametrize("name", ["patchwork", "patchwork-scan"])
def test_the_command_also_has_the_name_of_the_package(name: str) -> None:
    # "uvx patchwork-scan" looks for a command that has the name of the package.
    entry = importlib.metadata.EntryPoint(name, PROJECT["scripts"][name], "console_scripts")

    assert entry.load() is main


def test_the_package_metadata_match_pyproject() -> None:
    assert importlib.metadata.version(DISTRIBUTION) == PYPROJECT_VERSION, SYNC_HINT


def test_the_package_version_is_read_from_the_metadata() -> None:
    assert patchwork.__version__ == importlib.metadata.version(DISTRIBUTION) == PYPROJECT_VERSION


def test_the_version_is_read_from_the_patchwork_scan_distribution_and_from_no_other(
    monkeypatch,
) -> None:
    asked: list[str] = []

    def only_patchwork_scan(name: str) -> str:
        asked.append(name)
        if name == "patchwork-scan":
            return "9.9.9"
        raise importlib.metadata.PackageNotFoundError(name)  # dont le projet « patchwork » de PyPI

    monkeypatch.setattr(importlib.metadata, "version", only_patchwork_scan)
    try:
        assert importlib.reload(patchwork).__version__ == "9.9.9"
        assert asked == ["patchwork-scan"]
    finally:
        monkeypatch.undo()
        importlib.reload(patchwork)
    assert patchwork.__version__ == PYPROJECT_VERSION


def test_the_cli_option_reports_the_same_version() -> None:
    result = CliRunner().invoke(app, ["--version"])

    assert result.exit_code == 0 and result.output.strip() == f"patchwork {PYPROJECT_VERSION}"


def test_reports_carry_the_same_version_by_default() -> None:
    report = build_report(
        target="https://lab.example/",
        limits=ScanLimits(),
        allow_private=False,
        crawl=CrawlResult(()),
        components=[],
        assessment=None,
        engine=RemediationEngine([]),
    )

    assert json.loads(render_json(report))["tool"] == {
        "name": "patchwork",
        "version": PYPROJECT_VERSION,
    }


def test_the_user_agent_carries_the_same_version() -> None:
    assert f"Patchwork/{PYPROJECT_VERSION} " in USER_AGENT


def test_the_lock_file_matches_pyproject() -> None:
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    versions = [item["version"] for item in lock["package"] if item["name"] == DISTRIBUTION]

    assert versions == [PYPROJECT_VERSION]


def test_the_version_is_written_nowhere_else_in_the_source_code() -> None:
    offenders = []
    for path in sorted((ROOT / "src").rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and node.value == PYPROJECT_VERSION:
                offenders.append(f"{path.relative_to(ROOT).as_posix()}:{node.lineno}")

    assert offenders == []


def test_without_installed_metadata_the_version_is_explicitly_unknown(monkeypatch) -> None:
    def missing(name: str) -> str:
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", missing)
    try:
        reloaded = importlib.reload(patchwork)
        assert reloaded.__version__ == "0.0.0+unknown"
    finally:
        monkeypatch.undo()
        importlib.reload(patchwork)
    assert patchwork.__version__ == PYPROJECT_VERSION


@pytest.mark.parametrize(
    "name", ["README.md", "README.fr.md", "CONTRIBUTING.md", "CONTRIBUTING.fr.md"]
)
def test_documentation_does_not_hardcode_the_current_version(name: str) -> None:
    text = (ROOT / name).read_text(encoding="utf-8")

    assert f'version = "{PYPROJECT_VERSION}"' not in text
