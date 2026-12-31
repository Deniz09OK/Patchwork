"""Rendus Markdown et HTML de l'explication par IA : séparation, étiquetage, sécurité.

Aucun vrai Ollama ni réseau : résultats d'adaptation construits à la main, ou produits par le vrai
``AdaptationService`` avec un fournisseur factice.
"""

import ast
import dataclasses
import json
import os
import re
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path

import pytest
from markupsafe import escape

from patchwork.ai.service import AdaptationOutcome, AdaptationService, Fallback
from patchwork.ai.types import AdaptedText
from patchwork.report.build import build_report
from patchwork.report.export import render_json
from patchwork.report.html import render_html
from patchwork.report.markdown import render_markdown
from patchwork.report.model import FALLBACK_WARNINGS, Report
from patchwork.report.view import (
    EXPLANATION_HEADING,
    EXPLANATION_NOTICE,
    FALLBACK_HEADING,
    FALLBACK_LABELS,
    ExplanationView,
    build_view,
)
from tests.unit import report_cases as cases
from tests.unit.test_report_render import (
    ALLOWED_ATTRIBUTES,
    ALLOWED_TAGS,
    flatten,
    inspect,
    parse,
    plain,
)
from tests.unit.test_report_v3 import (
    ADAPTED,
    AI_CASES,
    HOSTILE_PROVIDERS,
    SECRET,
    adapted_outcome,
    build,
    context,
    fallback_outcome,
    through_service,
)

GOLDEN = Path(__file__).parent.parent / "fixtures" / "report"
UPDATE = os.environ.get("PATCHWORK_UPDATE_GOLDEN") == "1"
NO_AI = [*cases.CASES, *cases.ACTIVE_CASES]

HOSTILE_TEXT = AdaptedText(
    summary=(
        "<script>alert(1)</script> <img src=x onerror=alert(1)> [clic](javascript:alert(1)) "
        "![i](https://evil.example/p.png) <https://evil.example/auto> https://evil.example/bare "
        "www.evil.example\n# Faux titre\n---\n- faux item\n"
        "`` ``` ```` `fence` <b>gras</b>\n| a | b |\n|---|---|\n| x | y |\n"
        "1. faux item\n2. autre </li></ol><h1>Titre</h1>\n---\n- liste imbriquée\n+ autre liste\n"
        "2) encore\n> citation ***\n===\n&amp; &lt;b&gt; \u202e inversé \u200b caché"
    ),
)


def render_pair(report: Report) -> tuple[str, str]:
    return render_markdown(report), render_html(report)


def hostile_report() -> Report:
    arguments = cases.hostile()
    return build_report(
        engine=cases.hostile_engine(),
        clock=cases.clock,
        tool_version="0.1.0",
        ai=context(lambda r, c: AdaptationOutcome(r, HOSTILE_TEXT, None, None, from_cache=False)),
        **arguments,
    )


REPORTS: dict[str, Callable[[], Report]] = {**AI_CASES, "ai_hostile": hostile_report}


def text(path: Path) -> str:
    return path.read_bytes().decode("utf-8").replace("\r\n", "\n")


def esc(value: str) -> str:
    """Le même échappement HTML que Jinja (l'apostrophe devient « &#39; »)."""
    return str(escape(value))


def collapsed(value: str) -> str:
    return " ".join(value.split())


def is_subsequence(small: Sequence[str], big: Sequence[str]) -> bool:
    iterator = iter(big)
    return all(line in iterator for line in small)


def visible_html(rendered: str) -> str:
    return collapsed(" ".join(inspect(rendered).text))


def visible_markdown(rendered: str) -> str:
    return collapsed(" ".join(plain(token) for token in parse(rendered) if token.type == "inline"))


def displayed(value: str) -> str:
    """Ce qu'un lecteur voit d'un texte généré : une ligne, sans caractère invisible."""
    return collapsed(re.sub(r"[\u202e\u200b\u2028\u2029]", " ", value))


def headings_of(rendered: str) -> list[str]:
    tokens = parse(rendered)
    return [
        plain(tokens[index + 1])
        for index, token in enumerate(tokens)
        if token.type == "heading_open"
    ]


def adapted_texts(report: Report) -> list[AdaptedText]:
    found = []
    for item in (*report.components, *report.findings):
        text_info = item.remediation.adaptation.text
        if text_info is not None:
            found.append(AdaptedText(text_info.summary))
    return found


# --- Fichiers de référence ---


@pytest.mark.parametrize("name", list(REPORTS))
@pytest.mark.parametrize(("extension", "render"), [("md", render_markdown), ("html", render_html)])
def test_ai_rendering_matches_the_golden_file(name: str, extension: str, render) -> None:
    rendered = render(REPORTS[name]())
    golden = GOLDEN / f"{name}.{extension}"
    if UPDATE:
        golden.write_bytes(rendered.encode("utf-8"))

    assert rendered == text(golden)


@pytest.mark.parametrize("name", list(REPORTS))
def test_ai_rendering_is_deterministic_with_one_final_newline(name: str) -> None:
    for first, second in zip(
        render_pair(REPORTS[name]()), render_pair(REPORTS[name]()), strict=True
    ):
        assert first == second and first.endswith("\n") and not first.endswith("\n\n")
        assert "\r" not in first


# --- Sans IA : rien ne change ---


@pytest.mark.parametrize("name", NO_AI)
def test_without_ai_nothing_about_ai_is_displayed(name: str) -> None:
    arguments = {**cases.CASES, **cases.ACTIVE_CASES}[name]()
    report = build_report(
        engine=cases.engine(), clock=cases.clock, tool_version="0.1.0", **arguments
    )
    view = build_view(report)

    assert view.ai is None
    for rendered in render_pair(report):
        for forbidden in ("by AI", "by an AI", "In simple words", "explanation", "Explanation"):
            assert forbidden not in rendered, forbidden
    for item in (*view.components, *view.cve_cards):
        assert item.remediation.explanation is None
    assert not any("written by the AI" in note for note in view.general_limits)


# --- Texte de la base inchangé et séparé du texte adapté ---


SAME_REPORT_WITHOUT_AI: dict[str, Callable[[], Report]] = {
    "ai_adapted": lambda: build("full"),
    "ai_mixed": lambda: build("full"),
    "ai_fallback": lambda: build("full"),
    "ai_no_eligible": lambda: build("minimal", components=[cases.WORDPRESS]),
    "ai_grouped": lambda: build("grouped"),
}


@pytest.mark.parametrize("name", list(SAME_REPORT_WITHOUT_AI))
def test_the_rendering_without_ai_is_a_subsequence_of_the_rendering_with_ai(name: str) -> None:
    plain_report, with_ai = SAME_REPORT_WITHOUT_AI[name](), REPORTS[name]()
    for without, with_text in zip(render_pair(plain_report), render_pair(with_ai), strict=True):
        before = without.splitlines()
        after = with_text.splitlines()
        assert is_subsequence(before, after), name  # chaque ligne de la base reste, dans l'ordre
        assert len(after) > len(before)


def test_the_kb_remediation_is_identical_in_the_model_and_the_view_with_or_without_ai() -> None:
    plain_report, ai_report = build("full"), AI_CASES["ai_adapted"]()

    for before, after in zip(
        [*plain_report.components, *plain_report.findings],
        [*ai_report.components, *ai_report.findings],
        strict=True,
    ):
        for field in ("title", "summary", "steps", "snippets", "fixed_in", "references", "caveats"):
            assert getattr(before.remediation, field) == getattr(after.remediation, field), field
    plain_view, ai_view = build_view(plain_report), build_view(ai_report)
    for before, after in zip(
        [*plain_view.components, *plain_view.cve_cards],
        [*ai_view.components, *ai_view.cve_cards],
        strict=True,
    ):
        for field in ("title", "summary", "steps", "snippets", "fixed_in", "references", "caveats"):
            assert getattr(before.remediation, field) == getattr(after.remediation, field), field


def test_each_explanation_comes_just_before_the_steps_of_its_own_remediation() -> None:
    report = AI_CASES["ai_adapted"]()
    markdown, html = render_pair(report)

    assert markdown.count(f"**{EXPLANATION_HEADING}**") == 5
    assert html.count(f'<span class="badge verify">{esc(EXPLANATION_HEADING)}</span>') == 5
    for rendered, escaped, steps in (
        (markdown, str, r"\n- Steps:"),
        (html, esc, r"</p>\n</article>\n<p>Steps:</p>"),
    ):
        # The explanation, the line that says where the steps come from, then the steps.
        end = re.escape(escaped(EXPLANATION_NOTICE)) + r"\*?" + steps
        assert len(re.findall(end, rendered)) == 5
        heading = escaped(EXPLANATION_HEADING)
        for item in (*report.components, *report.findings):
            if item.remediation.adaptation.status != "adapted":
                continue
            summary = escaped(item.remediation.summary)
            assert summary in rendered
            # the summary of the knowledge base comes first
            assert heading in rendered[rendered.index(summary) :]
        first_marker = rendered.index(heading)
        assert ADAPTED.summary not in rendered[:first_marker]  # jamais avant le texte de la base
        assert "Summary" in rendered[:first_marker]  # le texte de la base est déjà affiché


# --- Étiquetage : généré par IA et à vérifier ---


def test_adapted_text_is_labelled_as_generated_and_to_verify_in_both_formats() -> None:
    for rendered in render_pair(AI_CASES["ai_adapted"]()):
        assert "(written by an AI, to be verified)" in rendered
        assert (
            "The steps below come from the validated knowledge base, not from the AI. If this text "
            "says something else, follow the steps."
        ) in rendered
        assert "only source of truth" in rendered
        assert esc(EXPLANATION_HEADING) in rendered or EXPLANATION_HEADING in rendered
    markdown = render_markdown(AI_CASES["ai_adapted"]())
    assert "## AI explanations" in markdown
    assert re.search(r"Provider: `ollama`", markdown)
    assert "Model: `llama3.2:3b`" in markdown
    assert "5 CVE(s) and component(s) to explain: 5 explained by the AI, 0 without" in markdown


def test_the_limits_section_says_that_adapted_text_is_not_from_the_validated_base() -> None:
    markdown, html = render_pair(AI_CASES["ai_adapted"]())

    assert "does not come from the validated knowledge base" in markdown
    assert esc("does not come from the validated knowledge base") in html


# --- Repli, avertissements, statuts ---


@pytest.mark.parametrize("reason", sorted(FALLBACK_LABELS))
def test_a_fallback_shows_only_a_closed_label_and_the_kb_text_stays(reason: str) -> None:
    report = build("full", context(lambda r, c: fallback_outcome(r, Fallback(reason))))
    markdown, html = render_pair(report)

    for rendered, escaped in ((markdown, str), (html, esc)):
        assert (
            escaped(FALLBACK_HEADING) in rendered and escaped(FALLBACK_LABELS[reason]) in rendered
        )
        assert escaped(EXPLANATION_HEADING) not in rendered and EXPLANATION_NOTICE not in rendered
        assert escaped(FALLBACK_WARNINGS[reason]) in rendered
        assert rendered.count(escaped(FALLBACK_HEADING)) == 5
    assert "partial: at least one explanation is missing" in markdown


def test_a_mixed_report_shows_both_states_and_every_distinct_warning_once() -> None:
    markdown, html = render_pair(AI_CASES["ai_mixed"]())

    assert markdown.count(EXPLANATION_HEADING) == 1 and html.count(esc(EXPLANATION_HEADING)) == 1
    assert markdown.count(FALLBACK_HEADING) == 4 and html.count(esc(FALLBACK_HEADING)) == 4
    for warning in (FALLBACK_WARNINGS["rejected"], FALLBACK_WARNINGS["unavailable"]):
        assert markdown.count(warning) == 1
        assert html.count(esc(warning)) == 1
    assert "1 explained by the AI, 4 without an explanation" in markdown


def test_not_eligible_remediations_show_no_block_and_are_counted() -> None:
    report = AI_CASES["ai_adapted"]()
    view = build_view(report)
    missing = [
        item.remediation
        for item in (*view.components, *view.cve_cards)
        if not item.remediation.available
    ]

    assert missing and all(item.explanation is None for item in missing)
    assert view.ai is not None and "4 not sent to it" in view.ai.counts
    active = build("active_verified", context(lambda r, c: adapted_outcome(r)))
    probes = build_view(active).probes.items
    assert all(item.remediation is None or item.remediation.explanation is None for item in probes)
    assert render_markdown(active).count(EXPLANATION_HEADING) == 5  # jamais pour une sonde


def test_with_no_eligible_remediation_the_section_says_so_and_no_block_appears() -> None:
    markdown, html = render_pair(AI_CASES["ai_no_eligible"]())

    for rendered, escaped in ((markdown, str), (html, esc)):
        assert (
            escaped("0 CVE(s) and component(s) to explain: 0 explained by the AI, 0 without")
            in rendered
        )
        assert escaped(EXPLANATION_HEADING) not in rendered
        assert escaped(FALLBACK_HEADING) not in rendered
    assert "completed: no explanation is missing" in markdown


# --- Aucun contenu rejeté ni message de serveur ---


@pytest.mark.parametrize("label", list(HOSTILE_PROVIDERS))
def test_rejected_text_and_server_errors_never_reach_either_rendering(label: str) -> None:
    report = build("full", through_service(AdaptationService(HOSTILE_PROVIDERS[label]())))

    for rendered, escaped in zip(render_pair(report), (str, esc), strict=True):
        assert SECRET not in rendered and "9.9.9" not in rendered and "curl" not in rendered
        assert escaped(EXPLANATION_HEADING) not in rendered
        assert escaped(FALLBACK_HEADING) in rendered
    assert SECRET not in render_json(report)


# --- Contenus hostiles dans le texte adapté ---


def test_hostile_adapted_text_is_escaped_in_html_and_cannot_add_elements_or_attributes() -> None:
    rendered = render_html(hostile_report())
    inspector = inspect(rendered)

    assert set(inspector.tags) <= ALLOWED_TAGS
    for tag, attribute, _ in inspector.attributes:
        assert attribute in ALLOWED_ATTRIBUTES.get(tag, set()), (tag, attribute)
        assert not attribute.startswith("on")
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered
    for forbidden in ("<script", "<img", "<svg", "<b>", "<h1>Titre</h1>", "</ol><h1>"):
        assert forbidden not in rendered, forbidden
    visible = collapsed(" ".join(inspector.text))
    assert "onerror=alert(1)" in visible  # du texte, pas un attribut
    assert displayed(HOSTILE_TEXT.summary) in displayed(visible)  # présent en entier, comme texte
    assert not any(href.startswith("javascript") or "evil" in href for href, _ in inspector.links)
    assert [text for tag, text in inspector.headings if tag == "h2"].count("AI explanations") == 1
    assert not any("Faux titre" in text for _, text in inspector.headings)


def test_hostile_adapted_text_cannot_change_the_markdown_structure() -> None:
    rendered = render_markdown(hostile_report())
    without_ai = render_markdown(hostile_report_without_ai())
    baseline = headings_of(without_ai)
    headings = headings_of(rendered)
    kinds = Counter(token.type for token in flatten(parse(rendered)))
    known = Counter(token.type for token in flatten(parse(without_ai)))

    assert not kinds.keys() & {"html_block", "html_inline", "image", "hr", "blockquote_open"}
    # The only table is the one of the summary, with the same lines and the same cells.
    assert kinds["table_open"] == 1
    for part in ("table_open", "tr_open", "th_open", "td_open"):
        assert kinds[part] == known[part]
    assert headings.count("AI explanations") == 1
    assert [item for item in headings if item != "AI explanations"] == baseline
    assert "Faux titre" not in " ".join(headings) and "Titre" not in headings
    for token in flatten(parse(rendered)):
        if token.type == "link_open":
            assert token.attrs["href"].startswith(
                ("https://nvd.nist.gov/vuln/detail/CVE-", "https://example.com/")
            )
    assert not any(token.type == "fence" and "gras" in token.content for token in parse(rendered))


def hostile_report_without_ai() -> Report:
    return build_report(
        engine=cases.hostile_engine(), clock=cases.clock, tool_version="0.1.0", **cases.hostile()
    )


def test_hostile_adapted_text_stays_plain_text_in_both_formats() -> None:
    markdown, html = render_pair(hostile_report())

    for rendered, visible in ((markdown, visible_markdown(markdown)), (html, visible_html(html))):
        assert "javascript:alert(1)" in visible
        assert "<script>alert(1)</script>" in visible
        for invisible in ("\u202e", "\u200b"):  # bidi et largeur nulle
            assert invisible not in rendered


@pytest.mark.parametrize("name", NO_AI)
def test_without_ai_only_the_format_number_changes(name: str) -> None:
    """The report of version 4 is still in ``v4``: everything else is the same."""
    before = json.loads(text(GOLDEN / "v4" / f"{name}.json"))

    assert json.loads(text(GOLDEN / f"{name}.json")) == {**before, "schema_version": 5}


def test_a_missing_explanation_says_why_just_before_the_steps() -> None:
    markdown, html = render_pair(AI_CASES["ai_fallback"]())
    why = FALLBACK_LABELS["unavailable"]

    assert markdown.count(f"- **{FALLBACK_HEADING}** ({why}).\n- Steps:\n") == 5
    assert html.count(f"{FALLBACK_HEADING}</span> ({why}).</p>\n</article>\n<p>Steps:</p>") == 5


@pytest.mark.parametrize("name", ["ai_adapted", "ai_mixed", "ai_hostile"])
def test_both_formats_show_exactly_the_same_adapted_text(name: str) -> None:
    report = REPORTS[name]()
    markdown, html = render_pair(report)
    texts = adapted_texts(report)

    assert texts
    for visible in (visible_markdown(markdown), visible_html(html)):
        for item in texts:
            assert displayed(item.summary) in visible


# --- Cohérence avec le JSON et sécurité générale du HTML ---


@pytest.mark.parametrize("name", list(REPORTS))
def test_the_rendered_counts_match_the_json_report(name: str) -> None:
    report = REPORTS[name]()
    document = json.loads(render_json(report))
    markdown, html = render_pair(report)

    # The JSON counts the CVEs and the components, the page writes each explanation once by card.
    explained, missing = document["ai"]["adapted"], document["ai"]["fallback"]
    if name == "ai_grouped":
        # 2 components, and the cards of 3 and 2 CVEs and of the other version of apache.
        assert (explained, missing) == (8, 3)
        explained, missing = 5, 1
    assert markdown.count(EXPLANATION_HEADING) == explained
    assert html.count(esc(EXPLANATION_HEADING)) == explained
    assert markdown.count(FALLBACK_HEADING) == missing
    assert html.count(esc(FALLBACK_HEADING)) == missing
    assert f"{document['ai']['eligible']} CVE(s) and component(s) to explain" in markdown


@pytest.mark.parametrize("name", list(REPORTS))
def test_ai_html_is_still_a_passive_page_with_the_same_strict_csp(name: str) -> None:
    rendered = render_html(REPORTS[name]())
    inspector = inspect(rendered)
    policy = next(
        meta["content"]
        for meta in inspector.meta
        if (meta.get("http-equiv") or "").lower() == "content-security-policy"
    )

    assert set(inspector.tags) <= ALLOWED_TAGS
    assert "script-src 'none'" in policy and "default-src 'none'" in policy
    assert "unsafe-inline" not in policy
    assert "<script" not in rendered.lower()
    assert policy == next(
        m["content"]
        for m in inspect(render_html(build("full"))).meta
        if (m.get("http-equiv") or "").lower() == "content-security-policy"
    )  # la feuille de style, donc l'empreinte, n'a pas changé


def test_the_renderers_use_only_the_report_model_never_the_ai_package() -> None:
    root = Path(build_view.__code__.co_filename).parent
    for name in ("view.py", "markdown.py", "html.py", "links.py", "sanitize.py"):
        tree = ast.parse((root / name).read_text(encoding="utf-8"))
        modules = [
            node.module
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module
        ] + [
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        ]
        assert not any(module.startswith("patchwork.ai") for module in modules), name
    for template in (root / "templates").iterdir():
        source = template.read_text(encoding="utf-8")
        assert "|safe" not in source and "autoescape" not in source and "Markup" not in source


def test_the_explanation_view_exposes_no_raw_error_or_warning_field() -> None:
    names = {field.name for field in dataclasses.fields(ExplanationView)}

    assert names == {"heading", "text", "missing", "notice"}
