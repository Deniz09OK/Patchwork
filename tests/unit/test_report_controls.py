"""One cleaning for the three formats: no character that is hidden but changes what is shown."""

import json
from dataclasses import replace

import pytest
from pydantic import BaseModel

from patchwork.report.build import build_report
from patchwork.report.export import render_json
from patchwork.report.html import render_html
from patchwork.report.markdown import render_markdown
from patchwork.report.model import Report
from patchwork.report.sanitize import remove_controls
from tests.unit import report_cases as cases

CONTROLS = {
    "null": "\x00",
    "bell": "\x07",
    "escape": "\x1b",
    "delete": "\x7f",
    "control sequence": "\x9b",
    "zero width": "\u200b",
    "right to left": "\u202e",
    "isolate": "\u2066",
    "byte order mark": "\ufeff",
    "tag": "\U000e0041",
    "private use": "\ue000",
    "line separator": "\u2028",
    "paragraph separator": "\u2029",
}
every_control = pytest.mark.parametrize("control", CONTROLS.values(), ids=CONTROLS)


def report_with(description: str) -> Report:
    """A complete report whose first CVE has this description."""
    arguments = cases.full()
    assessment = arguments["assessment"]
    first, *others = assessment.findings
    findings = (replace(first, description=description), *others)
    arguments["assessment"] = replace(assessment, findings=findings)
    return build_report(engine=cases.engine(), clock=cases.clock, tool_version="0.1.0", **arguments)


@every_control
def test_a_control_character_becomes_a_space(control: str) -> None:
    assert remove_controls(f"a{control}b") == "a b"
    assert remove_controls(f"a{control}b\nc", keep_newlines=True) == "a b\nc"


def test_a_lone_half_of_a_character_becomes_a_space() -> None:
    assert remove_controls("a\ud800b") == "a b"


@pytest.mark.parametrize(
    ("text", "one_line", "lines"),
    [
        ("a\nb\tc", "a b c", "a\nb\tc"),
        ("a\r\nb\rc", "a  b c", "a\nb\nc"),
        ("a\x0bb\x0cc\x85d", "a b c d", "a b c d"),
    ],
)
def test_the_ends_of_lines_and_the_tabulations_can_be_kept(text, one_line, lines) -> None:
    assert remove_controls(text) == one_line
    assert remove_controls(text, keep_newlines=True) == lines


@pytest.mark.parametrize("text", ["", "plain", "é ç 漢字 – « » …", "a\u00a0b\u202fc", "🙂"])
def test_an_ordinary_text_does_not_change(text: str) -> None:
    assert remove_controls(text) == remove_controls(text, keep_newlines=True) == text


@every_control
def test_the_three_formats_apply_the_same_cleaning(control: str) -> None:
    report = report_with(f"one{control}two\nthree\tfour")
    json_text, markdown, html = render_json(report), render_markdown(report), render_html(report)

    for text in (json_text, markdown, html):
        assert control not in text
        assert remove_controls(text, keep_newlines=True) == text
    for escaped in (json.dumps(control)[1:-1], f"&#{ord(control)};", f"&#x{ord(control):x};"):
        assert escaped not in json_text + markdown + html
    descriptions = [item["description"] for item in json.loads(json_text)["findings"]]
    assert "one two\nthree\tfour" in descriptions  # the ends of lines and the tabulations stay
    assert "one two\nthree\tfour" in html
    assert "one two three four" in markdown  # on one line, as before


def test_every_text_of_the_json_document_is_cleaned_and_nothing_else_changes() -> None:
    class Document(BaseModel):
        text: str = "a\x1bb"
        texts: tuple[str, ...] = ("a\x1bb", "c")
        nested: list[dict[str, list[str | None]]] = [{"key": ["a\u202eb", None]}]
        number: float = 1.5
        flag: bool = True
        nothing: None = None

    assert json.loads(render_json(Document())) == {
        "text": "a b",
        "texts": ["a b", "c"],
        "nested": [{"key": ["a b", None]}],
        "number": 1.5,
        "flag": True,
        "nothing": None,
    }
