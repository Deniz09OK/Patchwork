"""The CVEs that have the same fix share one card: nothing is lost, nothing is mixed up."""

import json
import re
from collections.abc import Callable
from html import unescape
from pathlib import Path
from typing import Any

import pytest

from patchwork.cve.correlate import is_reason_to_verify
from patchwork.models import Confidence
from patchwork.remediation.engine import MANUAL_VERIFICATION_CAVEAT, is_caveat_of_one_cve
from patchwork.report.export import load_report, render_json
from patchwork.report.html import render_html
from patchwork.report.markdown import render_markdown
from patchwork.report.model import Report
from patchwork.report.view import EXPLANATION_HEADING, FALLBACK_HEADING, build_view
from tests.unit import report_cases as cases
from tests.unit.test_report_render import inspect, parse, plain
from tests.unit.test_report_v3 import AI_CASES, UPDATE, build, text, validator

GOLDEN = Path(__file__).parent.parent / "fixtures" / "report"
REFERENCES = sorted(path.stem for path in GOLDEN.glob("*.json"))
TITLE = "Known vulnerabilities (CVE)"
OTHER = "CVE-2026-2001"
Card = tuple[str, str, list[str]]  # title, text before the list, one text for each CVE


def one_line(value: str) -> str:
    return " ".join(value.split())


def markdown_cards(report: Report) -> list[Card]:
    """What a reader of the Markdown sees, read by a real parser."""
    tokens = parse(render_markdown(report))
    cards: list[tuple[str, list[str], list[str]]] = []
    inside = in_list = False
    for index, token in enumerate(tokens):
        if token.type == "heading_open":
            title = plain(tokens[index + 1])
            if token.tag == "h2":
                inside = title == TITLE
            elif inside:
                cards.append((title, [], []))
                in_list = False
        elif inside and cards and token.type == "list_item_open" and token.level == 1 and in_list:
            cards[-1][2].append("")
        elif inside and cards and token.type == "inline":
            line = plain(token)
            if token.level == 1 and re.fullmatch(r"CVE:|CVEs, the most urgent first:", line):
                in_list = True
            elif in_list:
                cards[-1][2][-1] += f"{line}\n"
            elif line != cards[-1][0]:
                cards[-1][1].append(line)
    return [(title, "\n".join(before), cves) for title, before, cves in cards]


def html_cards(report: Report) -> list[Card]:
    def visible(part: str) -> str:
        return one_line(unescape(re.sub(r"<[^>]*>", " ", part)))

    section = render_html(report).partition('<h2 id="cve">')[2].partition("</section>")[0]
    cards = []
    for card in section.split('<article class="card">\n<h3>')[1:]:
        title, _, rest = card.partition("</h3>")
        before, _, listed = rest.partition('<ul class="cves">\n')
        cves = [visible(item) for item in listed.split("<li>\n<p>")[1:]]
        cards.append((unescape(title), visible(before), cves))
    return cards


BOTH = pytest.mark.parametrize("cards_of", [markdown_cards, html_cards])


def reference(name: str) -> Report:
    report = load_report(json.loads(text(GOLDEN / f"{name}.json")))
    assert isinstance(report, Report)
    return report


def scores(finding: dict[str, Any]) -> list[str]:
    cvss, priority = finding["cvss"], finding["priority"]
    return [
        f"CVSS score: {cvss['base_score']:.1f} " if cvss else "no CVSS score",
        f"priority: {priority['value']}" + ("" if priority["complete"] else " (incomplete"),
        "EPSS: " + ("" if finding["epss"] is None else f"{finding['epss']:.3f}"),
        "KEV: " + {True: "yes", False: "not listed", None: "unknown"}[finding["kev"]],
    ]


def test_the_grouped_report_matches_its_reference_and_the_schema() -> None:
    rendered = render_json(build("grouped"))
    if UPDATE:
        (GOLDEN / "grouped.json").write_bytes(rendered.encode("utf-8"))

    assert rendered == text(GOLDEN / "grouped.json")
    validator().validate(json.loads(rendered))


@BOTH
@pytest.mark.parametrize("name", REFERENCES)
def test_each_cve_of_the_json_is_once_in_the_section_with_all_its_data(
    name: str, cards_of: Callable[[Report], list[Card]]
) -> None:
    document = json.loads(text(GOLDEN / f"{name}.json"))
    cards = cards_of(reference(name))
    entries = [(title, before, cve) for title, before, cves in cards for cve in cves]

    assert len(entries) == len(document["findings"])
    for finding in document["findings"]:
        name_and_version = f"on {finding['component']['name']} {finding['component']['version']}"
        found = [
            (before, one_line(cve))
            for title, before, cve in entries
            if cve.split()[0] == finding["id"]
            and re.search(rf"{re.escape(name_and_version)}(?: with|$)", title)
        ]
        assert len(found) == 1, finding["id"]
        before, cve = found[0]
        for expected in (one_line(finding["description"]), *scores(finding)):
            assert expected in cve, (finding["id"], expected)
        assert ("actively exploited" in cve.split("CVSS")[0].split("no CVSS")[0]) is (
            finding["kev"] is True
        )
        remediation = finding["remediation"]
        for caveat in remediation["caveats"]:
            assert (caveat in one_line(before)) + (caveat in cve) == 1, caveat
        for step in remediation["steps"]:
            assert step in before
        assert f"Confidence {finding['confidence']}" in one_line(before).replace(":", "")


@BOTH
def test_the_cards_of_the_grouped_report(cards_of: Callable[[Report], list[Card]]) -> None:
    cards = cards_of(build("grouped"))

    assert [(title, [cve.split()[0] for cve in cves]) for title, _, cves in cards] == [
        (
            "3 CVEs on apache 2.4.38 with the same remediation",
            ["CVE-2026-1002", "CVE-2026-1001", "CVE-2026-1003"],
        ),
        (
            "2 CVEs on php 7.2.10 without a validated remediation",
            ["CVE-2026-2002", "CVE-2026-2001"],
        ),
        ("CVE-2026-1001 on apache 2.4.39", ["CVE-2026-1001"]),  # another version
        (
            "2 CVEs on apache 2.4.38 with the same remediation",
            ["CVE-2099-1002", "CVE-2099-1001"],
        ),
        (
            "3 CVEs on apache 2.4.38 with the same remediation",  # another confidence
            ["CVE-2026-1004", "CVE-2026-1006", "CVE-2026-1005"],
        ),
        ("CVE-2026-2003 on php 7.2.10", ["CVE-2026-2003"]),
    ]
    labels = [
        "Remediation that covers these CVEs",
        "No validated remediation yet",
        "Remediation that covers this CVE",
        "Indirect remediation: component rule that does not cite these CVEs, to be verified",
        "Remediation that covers these CVEs",
        "No validated remediation yet",
    ]
    for (_, before, _), label in zip(cards, labels, strict=True):
        assert label in before


@BOTH
def test_a_caveat_that_speaks_of_one_cve_is_with_this_cve(
    cards_of: Callable[[Report], list[Card]],
) -> None:
    cards = cards_of(build("grouped"))
    _, before, indirect = cards[3]
    _, before_possible, possible = cards[4]

    for cve in indirect:
        assert f"does not cite {cve.split()[0]}: " in cve and cve.count("does not cite") == 1
    assert "does not cite CVE" not in before
    systems, versions = "NVD limits this CVE to", "NVD does not say which versions of apache"
    assert [(systems in cve, versions in cve) for cve in possible] == [
        (True, False),
        (True, True),
        (False, True),
    ]
    assert systems not in before_possible and versions not in before_possible
    # The same place in a card with one CVE.
    _, before_single, (single,) = cards[5]
    assert systems in single and systems not in before_single
    # The other caveats are written once, in the card.
    assert before_possible.count(MANUAL_VERIFICATION_CAVEAT) == 1 == before.count("backport fixes")
    assert not [cve for cve in possible if "backport fixes" in cve]


@BOTH
def test_several_cves_without_a_remediation_share_a_text_that_names_none(
    cards_of: Callable[[Report], list[Card]],
) -> None:
    cards = cards_of(build("grouped"))
    several, single = cards[1][1], cards[5][1]

    assert "in the knowledge base for these CVEs on php 7.2.10. No remediation is" in several
    assert not re.search(r"CVE-\d", several)
    assert "in the knowledge base for CVE-2026-2003 on php 7.2.10. No remediation is" in single


@BOTH
def test_the_explanation_or_its_absence_is_written_once_in_a_card(
    cards_of: Callable[[Report], list[Card]],
) -> None:
    cards = cards_of(AI_CASES["ai_grouped"]())

    # The same cards as without the AI, even if a text comes from the cache or not.
    assert [card[0] for card in cards] == [card[0] for card in cards_of(build("grouped"))]
    counts = [
        (before.count(EXPLANATION_HEADING), before.count(FALLBACK_HEADING))
        for _, before, _ in cards
    ]
    assert counts == [(1, 0), (0, 0), (1, 0), (1, 0), (0, 1), (0, 0)]
    for _, _, cves in cards:
        assert not [cve for cve in cves if EXPLANATION_HEADING in cve or FALLBACK_HEADING in cve]


def test_a_hostile_description_stays_a_text_in_the_list() -> None:
    report = build("grouped")
    markdown, html = render_markdown(report), render_html(report)
    description = one_line(cases.HOSTILE_IN_A_LIST)

    for cards in (markdown_cards(report), html_cards(report)):
        shown = [cve for _, _, cves in cards for cve in cves if description in one_line(cve)]
        assert [cve.split()[0] for cve in shown] == [
            "CVE-2026-1001",
            "CVE-2026-2001",
            "CVE-2026-1001",
        ]
    # The structure is the one of the same report with ordinary descriptions.
    findings = [item.model_copy(update={"description": "Text."}) for item in report.findings]
    calm = report.model_copy(update={"findings": findings})
    kinds = [(token.type, token.tag, token.level) for token in parse(markdown)]
    assert kinds == [(item.type, item.tag, item.level) for item in parse(render_markdown(calm))]
    assert inspect(html).tags == inspect(render_html(calm)).tags
    assert inspect(html).links == inspect(render_html(calm)).links


def changed(report: Report, position: int, **fields: object) -> Report:
    """The report with another remediation for one of its CVEs."""
    findings = list(report.findings)
    finding = findings[position]
    remediation = finding.remediation.model_copy(update=fields)
    findings[position] = finding.model_copy(update={"remediation": remediation})
    return report.model_copy(update={"findings": findings})


def test_a_caveat_that_not_all_the_cves_have_is_with_the_ones_that_have_it() -> None:
    report = build("grouped")
    own = "A caveat that nobody else has."
    for position in (0, 2):  # the first CVE of the card, then another one
        caveats = [*report.findings[position].remediation.caveats, own]
        card = build_view(changed(report, position, caveats=caveats)).cve_cards[0]

        assert len(card.cves) == 3 and own not in card.remediation.caveats
        with_it = [cve.id.label for cve in card.cves if own in cve.caveats]
        assert with_it == [report.findings[position].id]


@pytest.mark.parametrize(
    "fields",
    [
        {"title": "Another title"},
        {"summary": "Another summary."},
        {"steps": ["Another step."]},
        {"snippets": []},
        {"fixed_in": ["9.9"]},
        {"references": ["https://example.com/other"]},
        {"reviewed_on": "2026-01-01"},
        {"relation": "indirect"},
        {"manual_verification_required": True},
    ],
)
def test_a_fix_with_any_difference_has_its_own_card(fields: dict[str, object]) -> None:
    report = build("grouped")
    if "snippets" in fields:  # these ones have none
        snippet = reference("active_verified").probes.results[0].remediation
        assert snippet is not None and snippet.snippets
        fields = {"snippets": snippet.snippets}

    assert len(build_view(report).cve_cards) == 6
    assert len(build_view(changed(report, 2, **fields)).cve_cards) == 7


def test_another_confidence_has_its_own_card() -> None:
    report = build("grouped")
    findings = list(report.findings)
    findings[2] = findings[2].model_copy(update={"confidence": Confidence.CONFIRMED})
    cards = build_view(report.model_copy(update={"findings": findings})).cve_cards

    assert [(card.confidence_label, len(card.cves)) for card in (cards[0], cards[2])] == [
        ("probable", 2),
        ("confirmed", 1),
    ]


def test_two_products_with_the_same_version_and_no_fix_have_their_own_cards() -> None:
    report = build("grouped")
    findings = list(report.findings)
    first, second = (i for i, item in enumerate(findings) if item.id in ("CVE-2026-2002", OTHER))
    product = findings[second].component.model_copy(update={"name": "redis"})
    summary = findings[second].remediation.summary.replace("php", "redis")
    fix = findings[second].remediation.model_copy(update={"summary": summary})
    findings[second] = findings[second].model_copy(
        update={"component": product, "remediation": fix}
    )
    cards = build_view(report.model_copy(update={"findings": findings})).cve_cards

    titles = [card.heading for card in cards if "7.2.10" in card.heading]
    assert titles[:2] == [f"{findings[first].id} on php 7.2.10", f"{OTHER} on redis 7.2.10"]


def test_an_unknown_text_without_a_remediation_is_not_replaced() -> None:
    report = changed(build("grouped"), 1, summary="A text of another tool.")
    cards = build_view(report).cve_cards

    assert len(cards) == 7 and cards[1].remediation.summary == "A text of another tool."


def test_the_caveats_of_one_cve_are_recognized_where_they_are_written() -> None:
    caveats = {
        caveat
        for finding in build("grouped").findings
        for caveat in finding.remediation.caveats
        if is_caveat_of_one_cve(caveat)
    }

    assert len(caveats) == 4  # two reasons of the NVD, two CVEs that the rule does not cite
    assert sum(is_reason_to_verify(caveat) for caveat in caveats) == 2
