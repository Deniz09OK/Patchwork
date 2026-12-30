"""La base embarquée est chargée depuis la wheel installée, pas depuis le dépôt."""

import json
import os
import subprocess
import textwrap
from pathlib import Path

import pytest

pytestmark = pytest.mark.usefixtures("private_home")

REPOSITORY = Path(__file__).parent.parent.parent

SCRIPT = textwrap.dedent(
    """
    import importlib.resources
    import json
    from datetime import date

    from patchwork.models import Component, Confidence, CVEFinding, Severity
    from patchwork.remediation.engine import RemediationEngine
    from patchwork.remediation.loader import default_knowledge_root


    def finding(cve_id, name, version):
        return CVEFinding(
            cve_id, "", Component(name, version, (), Confidence.PROBABLE),
            Severity.HIGH, 1, None, None, None, Confidence.PROBABLE,
        )


    from datetime import UTC, datetime

    from patchwork.config import ScanLimits
    from patchwork.recon.crawler import CrawlResult
    from patchwork.report.build import build_report
    from patchwork.report.html import render_html
    from patchwork.report.markdown import render_markdown

    engine = RemediationEngine.from_knowledge_base(clock=lambda: date(2026, 12, 28))
    report = build_report(
        target="https://lab.example/", limits=ScanLimits(), allow_private=False,
        crawl=CrawlResult(()), components=[Component("nginx", "1.18.0", (), Confidence.PROBABLE)],
        assessment=None, engine=engine, clock=lambda: datetime(2026, 12, 5, tzinfo=UTC),
        tool_version="0.1.0",
    )
    markdown = render_markdown(report)
    html = render_html(report)
    cve = engine.remediate(finding("CVE-2021-41773", "apache", "2.4.49"))
    rule = engine.remediate(finding("CVE-2099-0001", "jquery", "3.4.1"))
    listed = engine.remediate(finding("CVE-2022-41741", "nginx", "1.18.0"))
    none = engine.remediate(finding("CVE-2099-0001", "nginx", "1.30.9"))
    from patchwork.safety.catalog import ProbeId
    config = {
        probe.value: [
            r.match.value, r.entry_id, [s.platform for s in r.snippets], len(r.references),
        ]
        for probe in ProbeId
        for r in [engine.remediate_config(probe)]
    }
    config_files = sorted(
        entry.name
        for entry in (default_knowledge_root() / "config").iterdir()
        if entry.suffix == ".yaml"
    )
    schemas = importlib.resources.files("patchwork.report") / "schemas"
    from patchwork.remediation.validate import validate_knowledge_base
    validation = validate_knowledge_base(default_knowledge_root(), today=date(2026, 12, 28))
    print(json.dumps({
        "schemas": [(schemas / f"report-v{n}.schema.json").is_file() for n in (1, 2)],
        "entries": [len(validation.entries), len(validation.errors)],
        "markdown": markdown.splitlines()[0],
        "html": [html.splitlines()[0], "Content-Security-Policy" in html, "<script" in html],
        "root": str(default_knowledge_root()),
        "cve": [cve.match.value, cve.entry_id, list(cve.fixed_in)],
        "rule": [rule.match.value, rule.entry_id, list(rule.fixed_in), rule.indirect],
        "listed": [listed.match.value, listed.entry_id, list(listed.fixed_in), listed.indirect],
        "none": [none.match.value, none.summary[:30]],
        "config": config,
        "config_files": config_files,
    }))
    """
)


@pytest.mark.integration
def test_engine_uses_the_knowledge_base_shipped_in_the_installed_wheel(
    wheel: Path, tmp_path: Path
) -> None:
    neutral = tmp_path / "neutral"
    neutral.mkdir()

    result = subprocess.run(  # noqa: S603
        ["uv", "run", "--no-project", "--with", str(wheel), "python", "-I", "-c", SCRIPT],  # noqa: S607
        cwd=neutral,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        timeout=300,
    )
    data = json.loads(result.stdout.strip().splitlines()[-1])

    root = Path(data["root"]).resolve()
    assert root.parts[-2:] == ("patchwork", "knowledge")
    assert REPOSITORY.resolve() not in root.parents
    assert data["schemas"] == [True, True]  # les deux schémas publiés sont dans la wheel
    assert data["entries"] == [13, 0]  # les treize entrées de la base, sans erreur
    assert data["markdown"] == "# Patchwork report"
    assert data["html"] == ["<!DOCTYPE html>", True, False]  # gabarits embarqués dans la wheel
    assert data["cve"] == ["cve", "CVE-2021-41773", ["2.4.51"]]
    assert data["rule"] == ["component", "jquery-lt-3-5-0", ["3.5.0"], True]
    assert data["listed"] == ["component", "nginx-stable", ["1.30.9"], False]
    assert data["config_files"] == [
        "exp-dir-listing.yaml",
        "exp-git-head.yaml",
        "exp-server-status.yaml",
    ]
    assert data["config"] == {
        "git-head": ["config", "EXP-GIT-HEAD", ["nginx", "apache", "iis"], 5],
        "server-status": ["config", "EXP-SERVER-STATUS", ["apache"], 2],
        "directory-listing": ["config", "EXP-DIR-LISTING", ["nginx", "apache", "iis"], 5],
    }
    assert data["none"][0] == "none"
    assert data["none"][1].startswith("No validated remediation yet")
