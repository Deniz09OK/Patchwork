"""The summary at the top of the Markdown and HTML reports: "What to do first"."""

import json
import re
from html.parser import HTMLParser
from itertools import pairwise
from pathlib import Path
from typing import NamedTuple

import pytest

from patchwork.cve.service import CVEAssessment
from patchwork.models import Component, Confidence, CVEFinding, Severity
from patchwork.report.build import build_report
from patchwork.report.export import render_json
from patchwork.report.html import render_html
from patchwork.report.markdown import render_markdown
from patchwork.report.model import Report
from tests.unit import report_cases as cases
from tests.unit.test_report_render import HOSTILE, RENDERED, build, parse, plain

ROOT = Path(__file__).parent.parent.parent
TITLE = "What to do first"
ORDER = (
    "Components with CVEs, the most urgent first. The fixes that Patchwork knows are in "
    '"Detected components" and "Known vulnerabilities (CVE)" below.'
)
HEADERS = [
    "Component",
    "CVEs",
    "Actively exploited (KEV)",
    "Fixed version",
    "CVEs with a remediation",
]


class Summary(NamedTuple):
    paragraphs: list[str]
    rows: list[list[str]]


def in_markdown(report: Report) -> Summary | None:
    tokens = parse(render_markdown(report))
    summary, inside = Summary([], []), False
    for token, content in pairwise(tokens):
        if token.type == "heading_open":
            if inside:
                return summary
            inside = plain(content) == TITLE
        elif not inside:
            continue
        elif token.type == "paragraph_open":
            summary.paragraphs.append(plain(content))
        elif token.type == "tr_open":
            summary.rows.append([])
        elif token.type in {"th_open", "td_open"}:
            summary.rows[-1].append(plain(content))
    return None


class _Reader(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.summary: Summary | None = None
        self._inside = False
        self._texts: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag == "h2" and ("id", "first") in attrs:
            self.summary, self._inside = Summary([], []), True
        if not self._inside or self.summary is None:
            return
        if tag == "tr":
            self.summary.rows.append([])
        elif tag in {"p", "th", "td"}:
            self._texts = self.summary.paragraphs if tag == "p" else self.summary.rows[-1]
            self._texts.append("")

    def handle_endtag(self, tag: str) -> None:
        if tag in {"p", "th", "td"}:
            self._texts = None
        elif tag == "section":
            self._inside = False

    def handle_data(self, data: str) -> None:
        if self._texts is not None:
            self._texts[-1] += data


def in_html(report: Report) -> Summary | None:
    reader = _Reader()
    reader.feed(render_html(report))
    reader.close()
    return reader.summary


FORMATS = pytest.mark.parametrize("read", [in_markdown, in_html], ids=["markdown", "html"])


def report_with(findings: tuple[CVEFinding, ...], **changes) -> Report:
    components = list(dict.fromkeys(item.component for item in findings))
    arguments = {
        **cases.minimal(),
        "components": components or [cases.NGINX],
        "assessment": CVEAssessment(findings=findings, assessed=tuple(components)),
        **changes,
    }
    return build_report(engine=cases.engine(), clock=cases.clock, tool_version="0.1.0", **arguments)


def cve(identifier: str, target: Component, priority: int, **changes) -> CVEFinding:
    known = {"cvss": 5.0, "severity": Severity.MEDIUM, "kev": False, "epss": 0.1}
    return cases.finding(identifier, target, priority=priority, **{**known, **changes})


@FORMATS
@pytest.mark.parametrize("name", [*RENDERED, *HOSTILE])
def test_the_summary_says_the_same_as_the_json(name: str, read) -> None:
    report = build(name)
    data = json.loads(render_json(report))
    exposed = [item["path"] for item in data["probes"]["results"] if item["outcome"] == "exposed"]
    groups: dict[tuple, list[dict]] = {}
    for finding in data["findings"]:
        key = (finding["component"]["name"], finding["component"]["version"])
        groups.setdefault(key, []).append(finding)

    summary = read(report)

    assert (summary is not None) == bool(exposed or groups)
    if summary is None:
        return
    assert len(summary.paragraphs) == bool(exposed) + bool(groups)
    if exposed:
        assert summary.paragraphs[0].startswith(f"{len(exposed)} exposure")
        assert re.findall(r"\((/\S*)\)", summary.paragraphs[0]) == exposed
    assert len(summary.rows) == (1 + len(groups) if groups else 0)
    for row, ((component, version), found) in zip(summary.rows[1:], groups.items(), strict=True):
        rule = next(
            item["remediation"]
            for item in data["components"]
            if (item["name"], item["version"]) == (component, version)
        )
        known = all(item["kev"] is not None for item in found)
        assert row[:2] == [f"{component} {version}", str(len(found))]
        assert row[2] == (
            str(sum(item["kev"] for item in found))
            if known
            else "unknown (CISA KEV source unavailable)"
        )
        assert row[3] == (
            rule["fixed_in"][0] if rule["relation"] == "component" else "unknown to Patchwork"
        )
        direct = sum(item["remediation"]["relation"] == "direct" for item in found)
        assert row[4] == f"{direct} of {len(found)}"


@FORMATS
def test_the_component_with_the_most_urgent_cve_comes_first(read) -> None:
    report = report_with(
        (
            cve("CVE-2026-0001", cases.NGINX, 900),
            cve("CVE-2099-0001", cases.NGINX, 800),
            cve("CVE-2099-0002", cases.NGINX, 700),
            cve("CVE-2099-0003", cases.JQUERY, 5),
            cve("CVE-2026-0002", cases.JQUERY, 10_500, kev=True),
            # To be verified: after the others, whatever its priority.
            cve("CVE-2099-0004", cases.WORDPRESS, 10_900, kev=True),
        )
    )

    summary = read(report)

    # The version alone: "or later" would include the vulnerable versions of another branch.
    assert summary == Summary(
        [ORDER],
        [
            HEADERS,
            ["jquery 3.4.1", "2", "1", "3.5.0", "1 of 2"],
            ["nginx 1.18.0", "3", "0", "1.20.1", "1 of 3"],
            ["wordpress 5.8", "1", "1", "unknown to Patchwork", "0 of 1"],
        ],
    )


@FORMATS
def test_without_kev_the_summary_says_it_and_never_zero(read) -> None:
    summary = read(build("degraded"))

    assert summary is not None and summary.rows[1:] == [
        ["nginx 1.18.0", "1", "unknown (CISA KEV source unavailable)", "1.20.1", "1 of 1"]
    ]


GIT, STATUS, LISTING = (
    "the Git repository (/.git/HEAD)",
    "the Apache status page (/server-status)",
    "the directory listing (/)",
)
EXPOSED_STATUS = cases.probe_result(
    cases.ProbeId.SERVER_STATUS,
    cases.Outcome.EXPOSED,
    cases.Reason.SIGNATURE_OBSERVED,
    signature=cases.Signature.APACHE_SERVER_STATUS,
    confidence=Confidence.CONFIRMED,
)


@FORMATS
@pytest.mark.parametrize(
    ("results", "sentence"),
    [
        (
            [cases.EXPOSED_GIT, cases.CLEAN_STATUS, cases.CLEAN_LISTING],
            f"1 exposure is confirmed: {GIT}.",
        ),
        (
            [cases.CLEAN_GIT, EXPOSED_STATUS, cases.EXPOSED_LISTING],
            f"2 exposures are confirmed: {STATUS} and {LISTING}.",
        ),
        (
            [cases.EXPOSED_GIT, EXPOSED_STATUS, cases.EXPOSED_LISTING],
            f"3 exposures are confirmed: {GIT}, {STATUS} and {LISTING}.",
        ),
    ],
    ids=["one", "two", "three"],
)
def test_an_exposure_without_any_cve_has_its_sentence_and_no_empty_table(
    results: list, sentence: str, read
) -> None:
    report = report_with((), ownership=cases.proof(), probe_results=results)

    assert read(report) == Summary([f'{sentence} See "Active probes" below.'], [])
    assert "<table" not in render_html(report)


@pytest.mark.parametrize("name", ["minimal", "active_loopback", "active_partial"])
def test_without_a_cve_or_an_exposure_there_is_no_summary(name: str) -> None:
    report = build(name)

    assert TITLE not in render_markdown(report) and TITLE not in render_html(report)


def test_the_readmes_name_the_summary_by_its_title() -> None:
    english = (ROOT / "README.md").read_text(encoding="utf-8")
    french = (ROOT / "README.fr.md").read_text(encoding="utf-8")

    assert f'| "{TITLE}" |' in english and f"| « {TITLE} » |" in french


@pytest.mark.parametrize(
    "name",
    [
        "a|b",
        "|",
        "a\\|b",
        "a\\\\|b",
        "`|`",
        "a\n|---|\n|b",
        "<b>|</b>",
        "https://evil.example/a|b",
        "https://evil.example/a\\|b",
        "https://evil.example/a\\\\|b",
        "www.evil.example|c@evil.example|",
        "https://evil.example/`|`",
    ],
)
def test_a_hostile_name_never_changes_the_cells_of_its_line(name: str) -> None:
    report = report_with((cve("CVE-2099-0001", cases.component(name, "1.0|2"), 100),))

    for summary in (in_markdown(report), in_html(report)):
        assert summary is not None and len(summary.rows) == 2
        component, *others = summary.rows[1]
        assert "".join(component.split()) == "".join(name.split()) + "1.0|2"
        assert others == ["1", "0", "unknown to Patchwork", "0 of 1"]

    line = next(line for line in render_markdown(report).splitlines() if line.endswith("0 of 1 |"))
    # GitHub reads the backslashes two by two: only an odd number of them escapes a bar.
    before = [len(backslashes) for backslashes in re.findall(r"(\\*)\|", line)]
    assert sum(count % 2 == 0 for count in before) == len(HEADERS) + 1
