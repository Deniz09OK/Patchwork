"""Malformed ``<![`` sections: the three parsers skip them and read the rest of the page."""

import ast
import random
from html.parser import HTMLParser
from pathlib import Path

import pytest

import patchwork
from patchwork.exposure.interpret import _Page
from patchwork.markup import TolerantHTMLParser
from patchwork.recon.html_parser import ObservationHTMLParser, parse_html
from patchwork.safety.verification import _HeadMetaParser
from tests.fakes import give_up_on_sections

ROOT = Path(patchwork.__file__).parent
COMMON = "markup.py"
PARSERS = [ObservationHTMLParser, _Page, _HeadMetaParser]
MALFORMED = ["<![ x]>", "<![x>", "<![->", "<![]>", "<![>", "<![ <b>", "<![x[ y ]]>", "<![\n&>"]
CUT = ["<![", "<![ ", "<![-", "<![x", "<![ x]", "<![- <b", "<![x[ <a href='/no'"]


@pytest.fixture(params=["this Python", "a Python that gives up"], autouse=True)
def declaration(request, monkeypatch) -> None:
    """Runs each test twice: later releases no longer raise, so the error is also simulated."""
    if request.param != "this Python":
        give_up_on_sections(monkeypatch)


def read(parser: HTMLParser, text: str) -> HTMLParser:
    parser.feed(text)
    parser.close()
    return parser


def seen(parser: HTMLParser) -> dict[str, object]:
    """What a parser of Patchwork noted, without the state of the standard parser."""
    standard = vars(HTMLParser())
    return {name: value for name, value in vars(parser).items() if name not in standard}


def meta(token: str) -> str:
    return f'<meta name="patchwork-verify" content="{token}">'


# --- What follows a section is read, what precedes a cut one too ---


@pytest.mark.parametrize("section", MALFORMED)
def test_the_passive_parser_reads_what_follows_a_malformed_section(section) -> None:
    page = parse_html(
        f'{section}<html lang="en"><head>{section}<meta name="generator" content="Site 1">'
        f'<link href="/s.css">{section}<script src="/a.js"></script></head>'
        f'<body>{section}<a href="/one">1</a>{section}<img src="/i.png">'
        f'<a href="/two">2</a></body></html>'.encode()
    )

    assert page.links == ["/one", "/two"]
    assert page.script_sources == ["/a.js"]
    assert page.generators == ["Site 1"]
    assert (page.link_hrefs, page.image_sources) == (["/s.css"], ["/i.png"])
    assert page.html_attributes == ["lang"]


@pytest.mark.parametrize("section", MALFORMED)
def test_the_probe_parser_reads_what_follows_a_malformed_section(section) -> None:
    page = _Page.parse(
        f"{section}<head>{section}<title>Index of /</title></head><body>{section}"
        f'<h1>Index of /</h1><pre>{section}<a href="../">../</a></pre>{section}<ul></ul>'
    )

    assert (page.title_text, page.h1) == ("Index of /", ["Index of /"])
    assert [(anchor.href, anchor.in_pre) for anchor in page.anchors] == [("../", True)]
    assert page.has_ul


@pytest.mark.parametrize("section", MALFORMED)
def test_the_ownership_parser_reads_what_follows_a_malformed_section(section) -> None:
    page = read(_HeadMetaParser(), f"{section}<head>{section}{meta('T')}</head><body>{meta('U')}")

    assert (page.in_head, page.outside_head) == (["T"], 1)


@pytest.mark.parametrize("section", MALFORMED)
def test_a_malformed_section_ends_without_waiting_for_the_end_of_the_page(section) -> None:
    # A cut page is read without close(): a section still open there would hide its title.
    page = _Page()
    page.feed(f"{section}<title>Home</title>")

    assert page.title_settled


@pytest.mark.parametrize("section", CUT)
def test_a_section_cut_at_the_end_of_the_page_loses_nothing_before_it(section) -> None:
    head = f'<head><title>Home</title>{meta("T")}<script src="/a.js"></script></head>'
    text = f'{head}<body><a href="/one">1</a>{section}'

    page = parse_html(text.encode())
    assert (page.links, page.script_sources) == (["/one"], ["/a.js"])
    probe = _Page.parse(text)
    assert (probe.title_text, [anchor.href for anchor in probe.anchors]) == ("Home", ["/one"])
    assert read(_HeadMetaParser(), text).in_head == ["T"]


# --- Ownership: a section proves nothing ---


def test_a_tag_inside_a_section_is_never_read() -> None:
    page = read(_HeadMetaParser(), f"<head><![ {meta('T')} ]></head><body>")

    assert (page.in_head, page.outside_head) == ([], 0)


def test_a_section_does_not_reopen_the_head() -> None:
    page = read(_HeadMetaParser(), f"<head></head><![ x]><head>{meta('T')}<body><![ x]>{meta('T')}")

    assert (page.in_head, page.outside_head) == ([], 2)


# --- No page stops a parser ---


def test_no_random_page_stops_a_parser() -> None:
    generator = random.Random(20261224)
    pieces = [
        *MALFORMED, *CUT, "<![CDATA[", "<![if x]>", "<![endif]>", "]]>", "]>", "<!", "<!-", "<!--",
        "<!-->", "-->", "<!doctype html>", "<!DOCTYPE", "<?x", "</", "</>", "</p", "<", ">", "&",
        "&#", "&#x", "&am", '"', "'", "=", " ", "\0", "é", "text", "<head>", "</head>", "<body>",
        "<title>", "</title>", "<script>", "</script>", "<svg>", "</svg>", "<textarea>",
        "<plaintext>", "<pre>", '<a href="/x">', "<a href='", '<meta name="', meta("T"), "<h1>",
    ]  # fmt: skip
    for _ in range(3000):
        text = "".join(generator.choices(pieces, k=generator.randint(1, 12)))
        for parser in PARSERS:
            read(parser(), text)
            cut = parser()
            for character in text:  # one character at a time: every place where a page can be cut
                cut.feed(character)
            cut.close()


def test_random_sections_change_nothing_in_a_page() -> None:
    generator = random.Random(20261224)
    blocks = [
        "<head>", "</head>", "<body>", "<title>Home</title>", "<title>Index of /</title>",
        '<a href="/x">x</a>', '<script src="/s.js"></script>', "<h1>H</h1>", "<ul><li>i</li></ul>",
        "<pre>text</pre>", "<svg></svg>", '<img src="/i.png">', meta("T"), meta("U"), "text",
        '<meta name="generator" content="G">',
    ]  # fmt: skip
    for _ in range(1000):
        page = generator.choices(blocks, k=generator.randint(1, 10))
        with_sections = "".join(generator.choice(["", *MALFORMED]) + block for block in page)
        for parser in PARSERS:
            assert seen(read(parser(), with_sections)) == seen(read(parser(), "".join(page)))


# --- Every module uses the common class ---


def users_of_the_standard_parser(source: str) -> set[str]:
    """Names imported from ``html.parser``, whatever the form of the import."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found.update(item.name for item in node.names if item.name == "html.parser")
        elif isinstance(node, ast.ImportFrom) and node.module in {"html", "html.parser"}:
            names = {f"{node.module}.{item.name}" for item in node.names}
            found.update(name for name in names if name.startswith("html.parser"))
    return found


def test_only_the_common_class_inherits_from_the_standard_parser() -> None:
    users = [
        path.relative_to(ROOT).as_posix()
        for path in sorted(ROOT.rglob("*.py"))
        if users_of_the_standard_parser(path.read_text(encoding="utf-8"))
    ]

    assert users == [COMMON]
    assert all(TolerantHTMLParser in parser.__bases__ for parser in PARSERS)


@pytest.mark.parametrize(
    "source",
    [
        "from html.parser import HTMLParser",
        "from html.parser import HTMLParser as Base",
        "import html.parser",
        "import html.parser as p",
        "from html import escape, parser",
    ],
)
def test_the_check_sees_every_form_of_import(source) -> None:
    assert users_of_the_standard_parser(source)
    assert not users_of_the_standard_parser("import html\nfrom html import escape")
