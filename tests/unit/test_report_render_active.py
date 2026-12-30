"""Rendus Markdown et HTML d'un rapport actif : mode, preuve, sondes, états, cohérence JSON."""

import dataclasses
import json
import re
from pathlib import Path

import pytest
from markdown_it import MarkdownIt

from patchwork.remediation.engine import RemediationEngine
from patchwork.report.build import build_report
from patchwork.report.export import render_json
from patchwork.report.html import render_html
from patchwork.report.markdown import render_markdown
from patchwork.report.model import Report
from patchwork.report.view import ERROR_LABELS, build_view
from patchwork.safety.ownership import ChallengeStore, Origin
from tests.unit import report_cases as cases
from tests.unit.test_report_render import inspect, parse, plain

ACTIVE = list(cases.ACTIVE_CASES)
PASSIVE = list(cases.CASES)


def build(name: str, engine: RemediationEngine | None = None) -> Report:
    arguments = {**getattr(cases, name)()}
    selected = engine or (cases.hostile_engine() if name.startswith("hostile") else cases.engine())
    return build_report(engine=selected, clock=cases.clock, tool_version="0.1.0", **arguments)


def headings(markdown: str, tag: str) -> list[str]:
    tokens = parse(markdown)
    return [
        plain(tokens[index + 1])
        for index, token in enumerate(tokens)
        if token.type == "heading_open" and token.tag == tag
    ]


def probe_section(markdown: str, title: str) -> str:
    part = markdown.split(f"### {title}\n", 1)[1]
    return re.split(r"\n#{2,3} ", part, maxsplit=1)[0]


# --- Mode et sections ---


@pytest.mark.parametrize("name", PASSIVE)
def test_a_passive_report_says_so_and_has_no_active_section(name: str) -> None:
    report = build(name)
    markdown = render_markdown(report)
    html = inspect(render_html(report))

    assert "- Mode: passive (ordinary GET and HEAD requests)" in markdown
    assert "- Proof of ownership: not requested (passive mode)" in markdown
    assert "- Active probes: not requested (passive mode)" in markdown
    for rendered in (
        headings(markdown, "h2"),
        [text for tag, text in html.headings if tag == "h2"],
    ):
        assert "Proof of ownership" not in rendered and "Active probes" not in rendered
    assert (
        "not exposed" not in markdown.lower() and "not exposed" not in " ".join(html.text).lower()
    )


@pytest.mark.parametrize("name", ACTIVE)
def test_an_active_report_says_so_and_shows_both_sections_in_order(name: str) -> None:
    report = build(name)
    markdown = render_markdown(report)
    html = inspect(render_html(report))
    expected = ["Scan summary", "Proof of ownership", "Active probes", "Detected components"]

    assert "- Mode: active-safe (passive crawl, then three active probes" in markdown
    for found in (headings(markdown, "h2"), [text for tag, text in html.headings if tag == "h2"]):
        positions = [found.index(item) for item in expected]
        assert positions == sorted(positions)
    assert "Mode" in " ".join(html.text) and "active-safe" in " ".join(html.text)


# --- Preuve de propriété ---


def test_verified_ownership_is_shown_with_the_short_fingerprint_only() -> None:
    markdown = render_markdown(build("active_verified"))
    html_text = " ".join(inspect(render_html(build("active_verified"))).text)

    for rendered in (markdown, html_text):
        assert "verified: the challenge was published on the target" in rendered
        assert "file /.well-known/patchwork-verify.txt" in rendered
        assert "https://lab.example" in rendered
        assert "2026-12-05T10:00:00Z" in rendered and "2026-12-06T10:00:00Z" in rendered
        assert cases.FINGERPRINT in rendered
        assert "neither the token nor its full hash is shown in the report" in rendered


def test_loopback_exemption_is_explicit_and_has_no_challenge_identifier() -> None:
    markdown = render_markdown(build("active_loopback"))
    html_text = " ".join(inspect(render_html(build("active_loopback"))).text)

    for rendered in (markdown, html_text):
        assert "proof waived: loopback target, no verification request" in rendered
        assert "loopback exemption (no challenge)" in rendered
        assert "Challenge identifier" not in rendered


def test_no_token_or_full_fingerprint_reaches_any_rendering(tmp_path: Path) -> None:
    token = "Pr1v4t3-T0k3n-" + "Q" * 29
    store = ChallengeStore(tmp_path / "challenges.json", token_factory=lambda: token)
    full_hash = store.issue(Origin.parse("https://lab.example")).challenge.token_sha256

    for name in ACTIVE:
        for rendered in (render_markdown(build(name)), render_html(build(name))):
            assert (token in rendered) is False
            assert (full_hash in rendered) is False
            assert re.search(r"[0-9a-f]{64}", rendered) is None


# --- Sondes ---


def test_probe_cards_show_every_field_and_the_direct_remediation() -> None:
    markdown = render_markdown(build("active_verified"))
    git = probe_section(markdown, "Git repository: /.git/HEAD")

    assert "- Result: **EXPOSED**" in git
    assert "- Request: `GET /.git/HEAD`" in git and "- Response: HTTP 200" in git
    assert "- Confidence: confirmed" in git
    assert "- Signature: Git HEAD file (branch reference)" in git
    assert "- Reason: signature observed directly" in git
    assert "- Truncated body: no" in git
    assert "**Remediation specific to this exposure (knowledge base entry)**" in git
    assert "Entrée fictive : dépôt Git exposé" in git
    listing = probe_section(markdown, "Directory listing: /")
    assert "- Truncated body: yes (body cut before its end)" in listing
    clean = probe_section(markdown, "Apache status page: /server-status")
    assert "- Result: **not exposed**" in clean and "- Response: HTTP 404" in clean
    assert "- Confidence: probable" in clean and "Remediation" not in clean


@pytest.mark.parametrize("truncated", [False, True])
def test_a_cut_page_is_never_described_as_a_complete_response(truncated: bool) -> None:
    listing = dataclasses.replace(cases.CLEAN_LISTING, truncated=truncated)
    results = [cases.CLEAN_GIT, cases.CLEAN_STATUS, listing]
    arguments = {**cases.active_loopback(), "probe_results": results}
    report = build_report(
        engine=cases.engine(), clock=cases.clock, tool_version="0.1.0", **arguments
    )
    card = probe_section(render_markdown(report), "Directory listing: /")
    html_text = " ".join(inspect(render_html(report)).text)
    complete = "complete response without the expected signature"
    cut = "body cut, but the part that was read rules the expected signature out"

    assert "- Result: **not exposed**" in card
    assert f"- Reason: {cut if truncated else complete}\n" in card
    assert (cut in html_text) is truncated and (complete in html_text) is not truncated
    assert ("- Truncated body: yes" in card) is truncated


def test_editorial_severity_is_labelled_and_never_confused_with_cvss() -> None:
    markdown = render_markdown(build("active_verified"))
    html_text = " ".join(inspect(render_html(build("active_verified"))).text)

    for rendered in (markdown, html_text):
        assert "information: editorial ranking from the remediation knowledge base" in rendered
        assert "(entry EXP-GIT-HEAD)" in rendered
        assert "it is not a CVSS score" in rendered
    git = probe_section(markdown, "Git repository: /.git/HEAD")
    assert "CVSS" in git.split("Editorial severity")[1].split("\n")[0]  # seulement pour la négation
    assert "CVSS score:" not in git and "Priority" not in git and "EPSS" not in git


def test_an_exposure_without_a_validated_entry_says_so_and_has_no_classification() -> None:
    report = build("active_verified", RemediationEngine([], clock=cases.clock))
    markdown = render_markdown(report)
    git = probe_section(markdown, "Git repository: /.git/HEAD")

    assert "**No validated remediation yet**" in git
    assert "no ranking in the knowledge base (no validated remediation)" in git
    assert "exposure(s) without a validated remediation in the knowledge base" in markdown


STATES = {
    "active_partial": [
        "PROBE INTERRUPTED",
        "PROBE NOT RUN (probes halted)",
        "PROBE NOT RUN",
    ],
    "active_degraded": ["inconclusive", "SERVER ERROR", "PROBE NOT RUN (request budget"],
}


@pytest.mark.parametrize(("name", "labels"), list(STATES.items()))
def test_unexecuted_interrupted_inconclusive_and_budget_states_are_explicit(name, labels) -> None:
    report = build(name)
    markdown = render_markdown(report)
    html_text = " ".join(inspect(render_html(report)).text)

    for label in labels:
        assert label in markdown and label in html_text
    assert "not_exposed" not in markdown and "not_exposed" not in html_text
    for item in build_view(report).probes.items:
        assert "not exposed" != item.outcome_label.lower()
        assert f"**{item.outcome_label}**" in markdown


def test_a_probe_that_did_not_run_is_never_shown_as_not_exposed() -> None:
    for name in ("active_partial", "active_degraded"):
        report = build(name)
        data = json.loads(render_json(report))
        markdown = render_markdown(report)
        for probe in build_view(report).probes.items:
            card = probe_section(markdown, probe.title)
            source = next(item for item in data["probes"]["results"] if item["id"] == probe.id)
            assert ("**not exposed**" in card) == (source["outcome"] == "not_exposed")
            if source["reason"] in {"not_run", "probes_halted", "budget_exhausted"}:
                assert "not exposed" not in card.replace('"not exposed"', "")
                assert "PROBE NOT RUN" in card


def test_every_error_reason_has_a_distinct_label_that_is_not_a_clean_result() -> None:
    assert len(set(ERROR_LABELS.values())) == len(ERROR_LABELS)
    assert not any("not exposed" in label.lower() for label in ERROR_LABELS.values())


def test_data_quality_and_budget_are_reported() -> None:
    degraded = render_markdown(build("active_degraded"))
    partial = render_markdown(build("active_partial"))

    assert "Request budget exhausted: the following probes were not run." in degraded
    assert "Probes not run: Directory listing: /." in degraded
    assert "Inconclusive probes: Git repository: /.git/HEAD." in degraded
    assert "Probes halted before the end (rate limiting, repeated errors or duration)." in partial
    assert "- Budget: 12 requests at most, retries included" in partial
    top = partial.split("## Scan summary")[0]
    assert "Partial active probes" in top and 'never "not exposed"' in top


# --- Cohérence JSON, Markdown, HTML ---


@pytest.mark.parametrize("name", ACTIVE)
def test_json_markdown_and_html_tell_the_same_probe_story(name: str) -> None:
    report = build(name)
    data = json.loads(render_json(report))
    view = build_view(report)
    markdown = render_markdown(report)
    html = inspect(render_html(report))
    html_text = " ".join(html.text)

    assert [probe.id for probe in view.probes.items] == [
        item["id"] for item in data["probes"]["results"]
    ]
    md_probe_headings = [item.title for item in view.probes.items]
    for title in md_probe_headings:
        assert title in headings(markdown, "h3")
        assert title in [text for tag, text in html.headings if tag == "h3"]
    for item, probe in zip(data["probes"]["results"], view.probes.items, strict=True):
        assert probe.outcome == item["outcome"]
        assert f"**{probe.outcome_label}**" in markdown and probe.outcome_label in html_text
        assert item["path"] in markdown and item["path"] in html_text
        assert (probe.remediation is not None) == (item["remediation"] is not None)
        assert ("HTTP" in probe.response) == (item["status_code"] is not None)
        if item["editorial_severity"]:
            assert item["editorial_severity"]["entry_id"] in markdown
    counts = {outcome: 0 for outcome in ("exposed", "not_exposed", "inconclusive", "error")}
    for item in data["probes"]["results"]:
        counts[item["outcome"]] += 1
    assert markdown.count("**EXPOSED**") == counts["exposed"]
    assert markdown.count("**not exposed**") == counts["not_exposed"]
    assert markdown.count("**inconclusive**") == counts["inconclusive"]
    ownership = data["ownership"]
    assert (ownership["challenge_fingerprint"] is None) == (cases.FINGERPRINT not in markdown)


def test_a_home_page_that_redirects_says_so_instead_of_a_missing_signature() -> None:
    listing = dataclasses.replace(cases.CLEAN_LISTING, status_code=302)
    results = [cases.CLEAN_GIT, cases.CLEAN_STATUS, listing]
    report = build_report(
        engine=cases.engine(),
        clock=cases.clock,
        tool_version="0.1.0",
        **{**cases.active_loopback(), "probe_results": results},
    )

    for text in (render_markdown(report), " ".join(inspect(render_html(report)).text)):
        assert text.count("redirect to another page of the site: no listing at this address") == 1


# --- Hostile ---


def test_hostile_remediations_of_probes_cannot_change_the_structure() -> None:
    report = build("hostile_active")
    markdown = render_markdown(report)
    html = inspect(render_html(report))

    expected = [
        "Data quality warnings",
        "What to do first",
        "Scan summary",
        "Data sources",
        "Proof of ownership",
        "Active probes",
        "Detected components",
        "Known vulnerabilities (CVE)",
        "Components not assessed",
        "Pages not explored, or only partly",
        "Limits of this report",
    ]
    assert headings(markdown, "h2") == expected
    assert [text for tag, text in html.headings if tag == "h2"] == expected
    for found in (headings(markdown, "h3"), [text for tag, text in html.headings if tag == "h3"]):
        assert "Faux titre" not in " ".join(found)
        assert "Git repository: /.git/HEAD" in found and "Directory listing: /" in found
    assert "<script>" not in render_html(report) and "javascript:alert(1)" in markdown
    hrefs = [href for href, _ in html.links]
    assert not any("onmouseover" in href or "(" in href for href in hrefs)


def test_a_hostile_origin_is_escaped_in_both_formats() -> None:
    document = json.loads(render_json(build("active_verified")))
    document["ownership"]["origin"] = "http://evil<svgonload=alert(1)>[x](javascript:alert(1))"
    report = Report.model_validate(document)
    markdown = render_markdown(report)
    html = render_html(report)

    assert "<svg" not in html and "&lt;svgonload=alert(1)&gt;" in html
    tokens = parse(markdown)
    kinds = {token.type for token in tokens}
    assert not kinds & {"html_block"}
    assert "`http://evil<svgonload=alert(1)>[x](javascript:alert(1))`" in markdown
    assert not any(
        token.type == "link_open" and "javascript" in token.attrs["href"]
        for parsed in tokens
        for token in (parsed.children or [])
    )
    assert "<svg" not in MarkdownIt("commonmark").render(markdown)
