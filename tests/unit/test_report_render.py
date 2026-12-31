"""Rendus Markdown et HTML : fichiers de référence, sécurité, cohérence avec le JSON."""

import base64
import hashlib
import json
import os
import re
from dataclasses import replace
from html.parser import HTMLParser
from pathlib import Path

import pytest
from markdown_it import MarkdownIt

from patchwork.config import ScanLimits
from patchwork.cve.correlate import NotCompared
from patchwork.cve.service import CVEAssessment
from patchwork.models import Component, Evidence, Severity
from patchwork.report import html as html_module
from patchwork.report import markdown as markdown_module
from patchwork.report.build import build_report
from patchwork.report.export import render_json
from patchwork.report.html import render_html, write_html
from patchwork.report.links import nvd_url, safe_https_url
from patchwork.report.markdown import (
    code_block,
    escape_inline,
    inline_code,
    link,
    render_markdown,
    write_markdown,
)
from patchwork.report.model import Report
from patchwork.report.view import build_view
from tests.unit import report_cases as cases

GOLDEN = Path(__file__).parent.parent / "fixtures" / "report"
SOURCES = Path(__file__).parent.parent.parent / "src" / "patchwork" / "report"
UPDATE = os.environ.get("PATCHWORK_UPDATE_GOLDEN") == "1"
RENDERED = [*cases.CASES, *cases.ACTIVE_CASES, "grouped"]  # passifs et actifs
HOSTILE = ["hostile", "hostile_active"]


def build(name: str) -> Report:
    arguments = {**cases.CASES[name]()} if name in cases.CASES else {**getattr(cases, name)()}
    engine = cases.hostile_engine() if name.startswith("hostile") else cases.engine()
    return build_report(engine=engine, clock=cases.clock, tool_version="0.1.0", **arguments)


def text(path: Path) -> str:
    return path.read_bytes().decode("utf-8").replace("\r\n", "\n")


# --- Fichiers de référence ----------------------------------------------------------------------


@pytest.mark.parametrize("name", RENDERED)
@pytest.mark.parametrize(("extension", "render"), [("md", render_markdown), ("html", render_html)])
def test_rendering_matches_the_golden_file(name: str, extension: str, render) -> None:
    rendered = render(build(name))
    golden = GOLDEN / f"{name}.{extension}"
    if UPDATE:
        golden.write_bytes(rendered.encode("utf-8"))

    assert rendered == text(golden)


@pytest.mark.parametrize("name", [*RENDERED, *HOSTILE])
@pytest.mark.parametrize("render", [render_markdown, render_html])
def test_rendering_is_deterministic_utf8_and_has_one_final_newline(name: str, render) -> None:
    first, second = render(build(name)), render(build(name))

    assert first == second
    assert first.endswith("\n") and not first.endswith("\n\n")
    assert "\r" not in first
    assert first.encode("utf-8").decode("utf-8") == first
    assert not first.startswith("﻿")


def test_files_are_written_as_utf8_without_newline_conversion(tmp_path: Path) -> None:
    report = build("full")

    write_markdown(report, tmp_path / "rapport.md")
    write_html(report, tmp_path / "rapport.html")

    for name, render in (("rapport.md", render_markdown), ("rapport.html", render_html)):
        raw = (tmp_path / name).read_bytes()
        assert raw == render(report).encode("utf-8")
        assert b"\r" not in raw and not raw.startswith(b"\xef\xbb\xbf")
    assert "é".encode() in (tmp_path / "rapport.md").read_bytes()


# --- Analyse du HTML ----------------------------------------------------------------------------

ALLOWED_TAGS = {
    "html", "head", "meta", "title", "style", "body", "header", "main", "section", "article",
    "h1", "h2", "h3", "p", "ul", "ol", "li", "dl", "dt", "dd", "span", "strong", "code", "pre", "a",
    "table", "thead", "tbody", "tr", "th", "td",
}  # fmt: skip
ALLOWED_ATTRIBUTES = {
    "html": {"lang"},
    "meta": {"charset", "http-equiv", "content", "name"},
    "section": {"aria-labelledby"},
    "h2": {"id"},
    "article": {"class"},
    "ul": {"class"},
    "p": {"class"},
    "span": {"class"},
    "a": {"href", "rel"},
    "th": {"scope"},
}


class Inspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.attributes: list[tuple[str, str, str | None]] = []
        self.links: list[tuple[str, str | None]] = []
        self.text: list[str] = []
        self.headings: list[tuple[str, str]] = []
        self._heading: str | None = None
        self.style = ""
        self._in_style = False
        self.meta: list[dict[str, str | None]] = []

    def handle_starttag(self, tag: str, attrs: list) -> None:
        self.tags.append(tag)
        for name, value in attrs:
            self.attributes.append((tag, name, value))
        if tag == "a":
            self.links.append((dict(attrs).get("href", ""), dict(attrs).get("rel")))
        if tag == "meta":
            self.meta.append(dict(attrs))
        if tag in ("h2", "h3"):
            self._heading = tag
            self.headings.append((tag, ""))
        self._in_style = tag == "style"

    def handle_endtag(self, tag: str) -> None:
        if tag in ("h2", "h3"):
            self._heading = None
        if tag == "style":
            self._in_style = False

    def handle_data(self, data: str) -> None:
        if self._in_style:
            self.style += data
        else:
            self.text.append(data)
            if self._heading:
                tag, previous = self.headings[-1]
                self.headings[-1] = (tag, previous + data)


def inspect(rendered: str) -> Inspector:
    inspector = Inspector()
    inspector.feed(rendered)
    inspector.close()
    return inspector


@pytest.mark.parametrize("name", [*RENDERED, *HOSTILE])
def test_html_contains_only_passive_elements(name: str) -> None:
    inspector = inspect(render_html(build(name)))

    assert set(inspector.tags) <= ALLOWED_TAGS
    for tag, attribute, _ in inspector.attributes:
        assert attribute in ALLOWED_ATTRIBUTES.get(tag, set()), (tag, attribute)
        assert not attribute.startswith("on")
        assert attribute not in {"src", "srcset", "style", "action", "formaction", "data"}


@pytest.mark.parametrize("name", [*RENDERED, *HOSTILE])
def test_html_page_is_self_contained_with_a_strict_csp(name: str) -> None:
    rendered = render_html(build(name))
    inspector = inspect(rendered)
    policy = next(
        meta["content"]
        for meta in inspector.meta
        if (meta.get("http-equiv") or "").lower() == "content-security-policy"
    )
    digest = base64.b64encode(hashlib.sha256(inspector.style.encode("utf-8")).digest()).decode()

    assert "default-src 'none'" in policy
    assert "script-src 'none'" in policy
    assert f"style-src 'sha256-{digest}'" in policy  # l'empreinte correspond à la feuille de style
    assert "unsafe-inline" not in policy and "unsafe-eval" not in policy
    assert "base-uri 'none'" in policy and "form-action 'none'" in policy
    assert {"name": "referrer", "content": "no-referrer"} in inspector.meta
    assert "@import" not in inspector.style and "url(" not in inspector.style
    assert (
        "<script" not in rendered.lower()
        and "javascript:" not in rendered.replace("javascript&#58;", "").split("<body>")[0]
    )


def test_the_bullets_of_a_highlighted_list_stay_inside_its_border() -> None:
    # A padding set on a list replaces the left margin that a browser keeps for its bullets.
    inspector = inspect(render_html(build("degraded")))
    padding = re.search(r"\.alerts \{ padding: ([^;]+);", inspector.style)

    assert ("ul", "class", "alerts") in inspector.attributes
    assert padding is not None
    values = padding.group(1).split()
    left = values[3] if len(values) == 4 else values[min(1, len(values) - 1)]
    assert float(left.removesuffix("rem")) >= 2


@pytest.mark.parametrize("name", [*RENDERED, *HOSTILE])
def test_html_links_are_validated_https_with_noopener_noreferrer(name: str) -> None:
    inspector = inspect(render_html(build(name)))

    for href, rel in inspector.links:
        assert re.fullmatch(r"https://[A-Za-z0-9\-._~:/?#@%&=+,;$!*']+", href), href
        assert rel == "noopener noreferrer"
        assert href.startswith(("https://nvd.nist.gov/vuln/detail/CVE-", "https://example.com/"))


def test_hostile_content_is_escaped_in_html() -> None:
    rendered = render_html(build("hostile"))
    inspector = inspect(rendered)
    visible = " ".join(inspector.text)

    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered
    assert "<script>" not in rendered and "<img" not in rendered and "<svg" not in rendered
    assert "onerror=alert(1)" in visible  # présent comme texte, pas comme attribut
    assert not any(attribute.startswith("on") for _, attribute, _ in inspector.attributes)
    # Seuls les liens validés sont cliquables : ni l'URL piégée ni celle avec parenthèses.
    hrefs = [href for href, _ in inspector.links]
    assert "https://example.com/ok" in hrefs
    assert not any("onmouseover" in href or "(" in href for href in hrefs)
    assert "https://nvd.nist.gov/vuln/detail/CVE-2026-0666" in hrefs
    assert not any("0667" in href for href in hrefs)  # identifiant invalide : pas de lien NVD
    assert "<code>https://example.com/a&#34;onmouseover=&#34;alert(1)</code>" in rendered


def test_html_structure_is_not_modified_by_external_text() -> None:
    inspector = inspect(render_html(build("hostile")))
    headings = [text for tag, text in inspector.headings if tag == "h2"]

    assert headings == [
        "Data quality warnings",
        "What to do first",
        "Scan summary",
        "Data sources",
        "Detected components",
        "Known vulnerabilities (CVE)",
        "Components not assessed",
        "Pages not explored, or only partly",
        "Limits of this report",
    ]
    assert not any("Faux titre" in text for _, text in inspector.headings)


# --- Analyse du Markdown (CommonMark) -------------------------------------------------------------


def parse(markdown: str):
    # With the tables, like GitHub: a text must not be able to begin one.
    return MarkdownIt("commonmark").enable("table").parse(markdown)


def flatten(tokens):
    for token in tokens:
        yield token
        if token.children:
            yield from flatten(token.children)


def plain(inline) -> str:
    parts = []
    for child in inline.children or []:
        if child.type in {"text", "code_inline"}:
            parts.append(child.content)
        elif child.type in {"softbreak", "hardbreak"}:
            parts.append(" ")
    return "".join(parts)


@pytest.mark.parametrize("name", [*RENDERED, *HOSTILE])
def test_markdown_has_no_html_images_or_unvalidated_links(name: str) -> None:
    tokens = list(flatten(parse(render_markdown(build(name)))))
    types = {token.type for token in tokens}

    assert not types & {"html_block", "html_inline", "image", "hr"}
    for token in tokens:
        if token.type == "link_open":
            href = token.attrs["href"]
            assert href.startswith(
                ("https://nvd.nist.gov/vuln/detail/CVE-", "https://example.com/")
            )
            assert safe_https_url(href) == href


def test_hostile_markdown_cannot_change_the_report_structure() -> None:
    rendered = render_markdown(build("hostile"))
    tokens = parse(rendered)
    headings = [
        plain(tokens[index + 1])
        for index, token in enumerate(tokens)
        if token.type == "heading_open"
    ]

    assert headings[0] == "Patchwork report"
    assert "Faux titre" not in " ".join(headings)
    assert [heading for heading in headings if heading.startswith("CVE-")] == [
        "CVE-2026-0666 on nginx 1.18.0",
        'CVE-2026-0667"><script>alert(1)</script> on '
        '<script>alert(1)</script> 1.0"><img src=x onerror=alert(1)>',
    ]
    assert "javascript:alert(1)" in rendered  # présent comme texte (échappé ou en code)
    assert all(
        token.attrs["href"] != "javascript:alert(1)"
        for token in flatten(tokens)
        if token.type == "link_open"
    )
    assert not any(token.type == "hr" for token in tokens)


def test_hostile_markdown_text_round_trips_as_plain_text() -> None:
    tokens = parse(render_markdown(build("hostile")))
    texts = [plain(token) for token in tokens if token.type == "inline"]
    expected = " ".join(cases.HOSTILE_DESCRIPTION.split())

    assert f"Description: {expected}" in texts


def test_code_fences_are_longer_than_any_backtick_run_in_their_content() -> None:
    tokens = parse(render_markdown(build("hostile")))
    fences = [token for token in tokens if token.type == "fence"]

    assert len(fences) == 1
    fence = fences[0]
    assert fence.info == "nginx"
    assert fence.content == "a\n```\nb\n````\n</code></pre><script>alert(1)</script>\n"
    assert len(fence.markup) == 5  # « ```` » (4) + 1


@pytest.mark.parametrize(
    "snippet",
    ["`", "``", "```", "````x", "a\n```\nb", "~~~\nx\n~~~", "    indenté", "</pre>"],
)
def test_code_blocks_survive_any_backtick_series(snippet: str) -> None:
    tokens = parse(str(code_block(snippet, "nginx")))
    fences = [token for token in tokens if token.type == "fence"]

    assert len(fences) == 1 and fences[0].content == snippet.rstrip("\n") + "\n"
    assert len(tokens) == 1


@pytest.mark.parametrize(
    "value",
    ["`", "``", "a `b` c", "``` `` `", "  espaces  ", "`début", "fin`", "x\ny\tz"],
)
def test_inline_code_round_trips(value: str) -> None:
    rendered = str(inline_code(value))
    inline = next(token for token in parse(rendered) if token.type == "inline")

    assert [child.type for child in inline.children] == ["code_inline"]
    assert inline.children[0].content == " ".join(value.split())


@pytest.mark.parametrize(
    "value",
    [
        "[x](javascript:alert(1))",
        "![i](https://evil.example/p.png)",
        "<script>alert(1)</script>",
        "<https://evil.example>",
        "https://evil.example/bare www.evil.example mail@evil.example",
        "# titre\n---\n- item\n1. un\n> citation\n| a | b |\n|---|---|",
        "*gras* _it_ ~~barré~~ `code` \\ & &amp; &#60;",
        "[ref]: https://evil.example\n[ref]",
        "$x$ ! ![",
    ],
)
def test_escaped_text_is_inert_and_round_trips(value: str) -> None:
    document = f"Texte : {escape_inline(value)}\n"
    tokens = parse(document)
    types = {token.type for token in flatten(tokens)}

    assert [token.type for token in tokens] == ["paragraph_open", "inline", "paragraph_close"]
    assert not types & {"link_open", "image", "html_inline", "html_block", "heading_open"}
    assert plain(tokens[1]) == "Texte : " + " ".join(value.split())


def test_control_and_bidirectional_characters_are_removed() -> None:
    assert escape_inline("a‮b\x00c​d") == "a b c d"
    assert str(inline_code("x‮y")) == "`x y`"
    assert "‮" not in str(code_block("x‮y"))


def test_markdown_link_is_a_link_only_for_a_validated_destination() -> None:
    assert str(link("a_b", "https://example.com/x")) == "[a\\_b](https://example.com/x)"
    assert str(link('https://evil.example/"x', None)) == '`https://evil.example/"x`'


# --- Liens ----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "http://example.com/a",
        "javascript:alert(1)",
        "https://user:pw@example.com/a",
        "https://example.com/a b",
        'https://example.com/a"b',
        "https://example.com/a(b)",
        "https://example.com/<x>",
        "https://example.com/a`b",
        "https://example.com/a\\b",
        "https:///path",
        "//example.com/a",
    ],
)
def test_unsafe_urls_are_not_clickable(value: str) -> None:
    assert safe_https_url(value) is None


def test_https_urls_are_accepted_and_nvd_links_need_a_valid_identifier() -> None:
    assert safe_https_url("https://example.com/a?b=c&d=e#f") is not None
    assert nvd_url("CVE-2026-0001") == "https://nvd.nist.gov/vuln/detail/CVE-2026-0001"
    for invalid in ("CVE-26-1", "cve-2026-0001", 'CVE-2026-0001"><x>', "CVE-2026-0001 ", ""):
        assert nvd_url(invalid) is None


# --- Cohérence JSON, Markdown et HTML -----------------------------------------------------------


@pytest.mark.parametrize("name", list(cases.CASES))
def test_json_markdown_and_html_tell_the_same_story(name: str) -> None:
    report = build(name)
    data = json.loads(render_json(report))
    markdown_tokens = parse(render_markdown(report))
    md_headings = [
        plain(markdown_tokens[i + 1])
        for i, token in enumerate(markdown_tokens)
        if token.type == "heading_open" and token.tag == "h3"
    ]
    html = inspect(render_html(report))
    html_headings = [text for tag, text in html.headings if tag == "h3"]
    markdown = " ".join(plain(token) for token in markdown_tokens if token.type == "inline")
    html_text = " ".join(html.text)

    assert md_headings == html_headings
    component_headings = [
        f"{c['name']} {c['version']}" if c["version"] else f"{c['name']} (unknown version)"
        for c in data["components"]
    ]
    finding_headings = [
        f"{f['id']} on {f['component']['name']} {f['component']['version']}"
        for f in data["findings"]
    ]
    assert md_headings == component_headings + finding_headings

    for finding in data["findings"]:
        priority = finding["priority"]
        incomplete = f"{priority['value']} (incomplete"
        for rendered in (markdown, html_text):
            assert (incomplete in rendered) == (not priority["complete"]) or (
                incomplete in rendered
            )
            for version in finding["remediation"]["fixed_in"]:
                assert version in rendered
        assert (f"priority: {incomplete}" in markdown) == (not priority["complete"])
        assert (incomplete in html_text) == (not priority["complete"])
    for status in data["cve_correlation"]["sources"].values():
        marker = {"stale": "STALE", "unavailable": "UNAVAILABLE"}.get(status["status"])
        for rendered in (markdown, html_text):
            if marker:
                assert marker in rendered
            if status["stale_since"]:
                assert status["stale_since"] in rendered
    for unassessed in data["cve_correlation"]["unassessed_components"]:
        label = f"{unassessed['name']} {unassessed['version'] or '(unknown version)'}"
        for rendered in (markdown, html_text):
            assert label in rendered
    for issue in data["scan"]["pages_not_explored"]:
        for rendered in (markdown, html_text):
            assert issue["url"] in rendered and issue["message"] in rendered
    for rendered in (markdown, html_text):
        # In the warnings, then with the pages. The crawl was not always stopped.
        partial = rendered.count("The results are partial.")
        assert partial == (2 if data["scan"]["crawl_interrupted"] else 0)
        assert "interrupted" not in rendered


@pytest.mark.parametrize(
    ("assessed", "status", "label"),
    [
        (True, "not_applicable", "no CVE correlation possible (partial version)"),
        (False, "not_requested", "CVE correlation not requested"),
    ],
)
def test_a_partial_version_is_shown_with_its_number(assessed: bool, status: str, label) -> None:
    arguments = cases.full() if assessed else cases.minimal()
    arguments["components"] = [cases.component("drupal", "10"), cases.component("hugo", "0.120")]
    report = build_report(
        engine=cases.engine(), clock=cases.clock, tool_version="0.1.0", **arguments
    )

    drupal, hugo = report.components
    assert (drupal.version, drupal.cve_check) == ("10", status)
    assert "drupal 10 (partial version)" in drupal.remediation.summary
    assert "partial" not in hugo.remediation.summary  # never compared with the CVEs
    markdown, html = render_markdown(report), inspect(render_html(report))
    titles = ["drupal 10 (partial version)", "hugo 0.120"]
    assert re.findall(r"^### (.+)$", markdown, re.MULTILINE)[:2] == titles  # then the CVEs
    assert [text for tag, text in html.headings if tag == "h3"][:2] == titles
    assert label in markdown and label in " ".join(html.text)


@pytest.mark.parametrize("name", RENDERED)
def test_both_formats_share_the_same_warnings(name: str) -> None:
    view = build_view(build(name))
    markdown = render_markdown(build(name))
    html_text = " ".join(inspect(render_html(build(name))).text)

    for warning in view.warnings:
        assert " ".join(warning.split()) in " ".join(html_text.split())
        # Le Markdown échappe certains caractères : on compare le texte rendu par un analyseur.
    plain_markdown = " ".join(plain(token) for token in parse(markdown) if token.type == "inline")
    for warning in view.warnings:
        assert " ".join(warning.split()) in plain_markdown


def test_each_remediation_relation_has_a_distinct_visible_label() -> None:
    markdown = render_markdown(build("full"))
    html_text = " ".join(inspect(render_html(build("full"))).text)

    for label in (
        "Remediation that covers this CVE",
        "Indirect remediation: component rule that does not cite this CVE, to be verified",
        "Remediation for this component",
        "No validated remediation yet",
    ):
        assert label in " ".join(html_text.split())
        assert label.split(": ")[0] in markdown
        assert "these CVEs" not in markdown + html_text  # one CVE in each card


NO_RULE = cases.component("jquery", "3.7.1")
NOT_LOOKED_FOR = "Patchwork did not look for the CVEs of this component: "
ADVISORIES = ". Read the advisories of the project or of the vendor."
NOTHING_TO_FIX = {
    "no CVE": (
        NO_RULE,
        CVEAssessment((), assessed=(NO_RULE,)),
        "No CVE found for this version",
        "No CVE of NVD matches this version. The most recent ones can be missing.",
    ),
    "another technology": (
        cases.CUSTOM,
        CVEAssessment(()),
        "Not compared with the CVEs",
        f"{NOT_LOOKED_FOR}technology that Patchwork does not compare{ADVISORIES}",
    ),
    "no version": (
        cases.PHP,
        CVEAssessment(()),
        "Not compared with the CVEs",
        f"{NOT_LOOKED_FOR}unknown version{ADVISORIES}",
    ),
    "a branch": (
        cases.component("apache", "2.4"),
        CVEAssessment(()),
        "Not compared with the CVEs",
        f"{NOT_LOOKED_FOR}partial version{ADVISORIES}",
    ),
    "no NVD": (
        NO_RULE,
        CVEAssessment((), unassessed=(NO_RULE,)),
        "CVEs not checked",
        "NVD gave no usable data for this component. Scan the site again later.",
    ),
    "not asked": (
        NO_RULE,
        None,
        "CVEs not checked",
        "This scan ran without --check-cve: it did not look for any CVE.",
    ),
}


@pytest.mark.parametrize(
    ("component", "assessment", "label", "summary"), NOTHING_TO_FIX.values(), ids=NOTHING_TO_FIX
)
def test_a_component_without_a_cve_has_a_neutral_badge(
    component: Component, assessment: CVEAssessment | None, label: str, summary: str
) -> None:
    arguments = {**cases.minimal(), "components": [component], "assessment": assessment}
    report = build_report(
        engine=cases.engine(), clock=cases.clock, tool_version="0.1.0", **arguments
    )
    markdown, html = render_markdown(report), render_html(report)

    assert f"\n**{label}**\n\n- {summary}\n" in markdown.replace("\\", "")
    assert f'<p><span class="badge neutral">{label}</span></p>\n<p>{summary}</p>\n' in html
    for rendered in (markdown, html):
        assert "No validated remediation yet" not in rendered and "before applying" not in rendered
        assert not re.search(r"\b(safe|secure|up to date)\b", rendered.partition("<body>")[2])
    # The JSON keeps the answer of the knowledge base.
    remediation = json.loads(render_json(report))["components"][0]["remediation"]
    assert remediation["relation"] == remediation["status"] == "none"
    assert remediation["summary"].startswith("No validated remediation yet in the knowledge base")


def test_only_the_version_that_has_a_cve_keeps_the_red_badge() -> None:
    old, new = cases.component("wordpress", "5.8"), cases.component("wordpress", "6.9.1")
    found = cases.finding(
        "CVE-2026-0003", old, priority=40, cvss=4.0, severity=Severity.MEDIUM, kev=False, epss=0.01
    )
    arguments = {
        **cases.minimal(),
        "components": [old, new],
        "assessment": CVEAssessment((found,), assessed=(old, new)),
    }
    report = build_report(
        engine=cases.engine(), clock=cases.clock, tool_version="0.1.0", **arguments
    )

    with_a_cve, without = (item.remediation for item in build_view(report).components)
    assert (with_a_cve.relation, with_a_cve.relation_label) == (
        "none",
        "No validated remediation yet",
    )
    assert "in the knowledge base for wordpress 5.8." in with_a_cve.summary
    assert (without.relation, without.relation_label) == (
        "neutral",
        "No CVE found for this version",
    )


@pytest.mark.parametrize(("size", "shown"), [(2 * 1024 * 1024, "2 MiB"), (1_572_864, "1.5 MiB")])
def test_the_limit_of_a_response_is_given_in_mib(size: int, shown: str) -> None:
    arguments = {**cases.minimal(), "limits": ScanLimits(max_response_bytes=size)}
    report = build_report(
        engine=cases.engine(), clock=cases.clock, tool_version="0.1.0", **arguments
    )

    for rendered in (render_markdown(report), render_html(report)):
        assert f"response limited to {shown}" in rendered and str(size) not in rendered


def test_presentation_never_turns_an_editorial_severity_into_cvss() -> None:
    for rendered in (render_markdown(build("full")), render_html(build("full"))):
        assert "severity" not in rendered.lower()
        assert "no CVSS score" in rendered  # CVE sans score : aucun niveau affiché
        assert "CVSS level: critical" in rendered


def test_degraded_and_stale_states_are_visible_at_the_top_of_the_report() -> None:
    degraded = render_markdown(build("degraded"))
    stale = render_markdown(build("full"))

    assert degraded.index("Data quality warnings") < degraded.index("Scan summary")
    for expected in (
        "CISA KEV unavailable",
        "FIRST EPSS unavailable",
        "Components not assessed for lack of NVD data: wordpress 5.8",
        "incomplete priority",
        "results are partial",
    ):
        assert expected in degraded
    assert "incomplete: FIRST EPSS and CISA KEV missing" in degraded
    assert "Stale NVD data (fetched on 2026-12-02T12:00:00Z)" in stale
    assert "to be verified manually" in stale
    assert "backport" in stale


def rendered_with(components: list[Component], assessment: CVEAssessment) -> tuple[str, str]:
    """The Markdown report, and the text of the HTML one."""
    arguments = {**cases.minimal(), "components": components, "assessment": assessment}
    report = build_report(
        engine=cases.engine(), clock=cases.clock, tool_version="0.1.0", **arguments
    )
    html = " ".join(" ".join(inspect(render_html(report)).text).split())
    return render_markdown(report), html


APACHE = cases.component("apache", "2.4")
JQUERY = cases.component("jquery", None)
NOTHING = "Nothing was compared with the CVEs: "
CANNOT = "Patchwork cannot compare these components. The next section says why."
NOT_COMPARED = {
    "no component": ([], CVEAssessment(()), "no component was detected.", []),
    "a branch": ([APACHE], CVEAssessment(()), CANNOT, ["apache 2.4: partial version"]),
    "no version": ([JQUERY], CVEAssessment(()), CANNOT, ["jquery: unknown version"]),
    "another technology": (
        [cases.CUSTOM],
        CVEAssessment(()),
        CANNOT,
        ["hugo 0.120.0: technology that Patchwork does not compare"],
    ),
    "no NVD": (
        [cases.NGINX, APACHE],
        CVEAssessment((), unassessed=(cases.NGINX,)),
        "NVD gave no usable data. The next section names each component.",
        ["apache 2.4: partial version", "nginx 1.18.0: NVD data missing or incomplete"],
    ),
}


@pytest.mark.parametrize(
    ("components", "assessment", "reason", "lines"), NOT_COMPARED.values(), ids=NOT_COMPARED
)
def test_a_report_never_says_that_nothing_was_found_if_nothing_was_searched(
    components, assessment, reason: str, lines: list[str]
) -> None:
    markdown, html = rendered_with(components, assessment)

    for text in (markdown, html):
        assert "No applicable CVE was found" not in text
        assert text.count(NOTHING) == 1 and f"{NOTHING}{reason}" in text
        assert ("Components not assessed" in text) == bool(lines)
        assert all(line in text for line in lines)
        missing = "Components not assessed for lack of NVD data: nginx 1.18.0."
        assert (missing in text) == bool(assessment.unassessed)
        assert ("CVEs not assessed (NVD unavailable)" in text) == bool(assessment.unassessed)


def test_the_components_that_were_left_out_are_named_next_to_those_that_were_compared() -> None:
    assessment = CVEAssessment((), assessed=(cases.NGINX,))

    for text in rendered_with([cases.NGINX, APACHE, JQUERY, cases.CUSTOM], assessment):
        assert text.count("No applicable CVE was found for the assessed components.") == 1
        assert NOTHING not in text and "lack of NVD data" not in text
        assert (
            "Components that Patchwork cannot compare with the CVEs: apache 2.4 (partial version), "
            "hugo 0.120.0, jquery (unknown version). The absence of CVEs shown does not apply to "
            "them."
        ) in text
        for reason in NotCompared:
            assert f"no CVE correlation possible ({reason})" in text
            assert f": {reason}" in text
        assert "nginx 1.18.0: " not in text


@pytest.mark.parametrize("name", ["full", "minimal"])
def test_the_delay_of_the_nvd_is_told_before_the_first_cve_and_in_the_limits(name: str) -> None:
    """With or without a CVE. If they were not asked for, only the limits speak of it."""
    report = build(name)
    markdown, html = render_markdown(report), " ".join(inspect(render_html(report)).text)

    delay = "NVD can take weeks or months to link a recent CVE to a product"
    for text in (markdown, html):
        # The summary at the top also names the section.
        part = text.partition("Scan summary")[2].partition("Known vulnerabilities (CVE)")[2]
        assert text.count(delay) == (1 if name == "full" else 0)
        if name == "full":
            assert part.index(delay) < part.index("CVE-2026-0001")
        limits = text.partition("Limits of this report")[2]
        assert "The CVEs come from NVD, which links some of them to a product weeks" in limits


def test_the_package_of_a_distribution_is_told_before_the_first_cve() -> None:
    evidence = (Evidence("https://lab.example/", "header:server", "nginx/1.18.0 (Ubuntu)"),)
    nginx = replace(cases.NGINX, evidence=evidence)
    php = replace(cases.component("php", "7.4.3"), evidence=cases.PHP.evidence)
    cve = replace(cases.full()["assessment"].findings[0], component=nginx)
    caveat = "nginx 1.18.0 comes from a package of the Ubuntu distribution"

    with_cve = rendered_with([nginx, php], CVEAssessment((cve,), assessed=(nginx, php)))
    without = rendered_with([nginx, php], CVEAssessment((), assessed=(nginx, php)))

    for text in with_cve:
        assert text.index(caveat) < text.index("Scan summary") < text.index("CVE-2026-0001 on")
        assert "php 7.4.3 comes from" not in text
    for text in without:  # with its component only: there is no CVE to doubt
        assert text.count(caveat) == 1 and caveat not in text.partition("Scan summary")[0]


def test_report_without_cve_correlation_says_so_prominently() -> None:
    markdown = render_markdown(build("minimal"))

    assert "CVE correlation was not requested" in markdown.split("## Scan summary")[0]


# --- Garde-fous de code -----------------------------------------------------------------------


def test_html_autoescape_is_enabled_and_unsafe_filters_are_never_used() -> None:
    assert html_module._environment().autoescape is True
    for path in [*SOURCES.glob("*.py"), *(SOURCES / "templates").glob("*.j2")]:
        content = path.read_text(encoding="utf-8")
        assert "|safe" not in content and "| safe" not in content, path.name
        assert "Markup" not in content and "markupsafe" not in content, path.name
        assert "autoescape=False" not in content.replace("autoescape=False,  # noqa", "X"), (
            path.name
        )
    assert "autoescape=False,  # noqa: S701" in (SOURCES / "markdown.py").read_text(
        encoding="utf-8"
    )


def test_markdown_engine_escapes_every_expression_by_default() -> None:
    environment = markdown_module._environment()
    template = environment.from_string("{{ value }} {{ value|code }}")

    assert template.render(value="[x](y) <b>") == "\\[x\\](y) \\<b\\> `[x](y) <b>`"


def test_templates_are_packaged_with_the_library() -> None:
    import importlib.resources

    folder = importlib.resources.files("patchwork.report") / "templates"
    names = sorted(entry.name for entry in folder.iterdir() if entry.name.endswith(".j2"))

    assert names == [
        "remediation.html.j2",
        "remediation.md.j2",
        "report.html.j2",
        "report.md.j2",
    ]


def test_empty_values_render_as_nothing() -> None:
    environment = markdown_module._environment()

    assert str(inline_code("  \n ")) == ""
    assert environment.from_string("[{{ value }}]").render(value=None) == "[]"
    assert escape_inline("") == ""


def test_csp_requires_the_embedded_stylesheet() -> None:
    from jinja2 import DictLoader, Environment

    environment = Environment(loader=DictLoader({html_module.TEMPLATE: "<html></html>"}))

    with pytest.raises(RuntimeError, match="style sheet"):
        html_module.content_security_policy(environment)
