"""Interprétation locale des sondes : signatures strictes, faux positifs, troncatures, hostilité."""

import dataclasses
import logging
import random
import re
from pathlib import Path
from urllib.parse import unquote

import pytest

from patchwork.exposure.interpret import (
    _REQUIRED_TITLES,
    FAILURE_REASONS,
    Outcome,
    ProbeResult,
    Reason,
    Signature,
    _decoded,
    failed,
    interpret,
)
from patchwork.models import Confidence
from patchwork.safety.catalog import PROBE_PATHS, ProbeId, ProbeResponse

SECRET = "S3NS1T1VE"
HTML = {"content-type": "text/html; charset=utf-8"}


def response(
    probe: ProbeId,
    body: bytes | str = b"",
    status: int = 200,
    headers: dict[str, str] | None = None,
    truncated: bool = False,
) -> ProbeResponse:
    data = body.encode("utf-8") if isinstance(body, str) else body
    return ProbeResponse(probe, status, {} if headers is None else headers, data, truncated)


def html(probe: ProbeId, body: str, **options) -> ProbeResult:
    return interpret(response(probe, body, headers=HTML, **options))


GIT = ProbeId.GIT_HEAD
STATUS = ProbeId.SERVER_STATUS
LISTING = ProbeId.DIRECTORY_LISTING

NGINX = (
    "<html>\r\n<head><title>Index of /</title></head>\r\n<body>\r\n<h1>Index of /</h1><hr><pre>"
    f'<a href="../">../</a>\r\n<a href="{SECRET}/">{SECRET}/</a>'
    "                      05-Dec-2026 10:00                   -\r\n"
    "</pre><hr></body>\r\n</html>\r\n"
)
APACHE_24 = f"""<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
<html>
 <head>
  <title>Index of /</title>
 </head>
 <body>
<h1>Index of /</h1>
  <table>
   <tr><th valign="top"><img src="/icons/blank.gif" alt="[ICO]"></th>
   <th><a href="?C=N;O=D">Name</a></th><th><a href="?C=M;O=A">Last modified</a></th></tr>
   <tr><th colspan="5"><hr></th></tr>
<tr><td><a href="{SECRET}.sql">{SECRET}.sql</a></td><td align="right">2026-12-05 10:00</td></tr>
   <tr><th colspan="5"><hr></th></tr>
</table>
<address>Apache/2.4.41 (Ubuntu) Server at example.com Port 80</address>
</body></html>
"""
APACHE_ENTITY = APACHE_24.replace("?C=N;O=D", "?C=N&amp;O=D")
PYTHON = f"""<!DOCTYPE HTML>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Directory listing for /</title>
</head>
<body>
<h1>Directory listing for /</h1>
<hr>
<ul>
<li><a href="{SECRET}.py">{SECRET}.py</a></li>
</ul>
<hr>
</body>
</html>
"""
IIS = (
    "<html><head><title>lab - /</title></head><body><H1>lab - /</H1><hr>\r\n\r\n<pre>"
    f'12/5/2026 10:00 AM        &lt;dir&gt; <A HREF="/{SECRET}/">{SECRET}</A><br>'
    f' 12/5/2026 10:01 AM         1433 <A HREF="/{SECRET}.config">{SECRET}.config</A><br>'
    "</pre><hr></body></html>"
)
STATUS_PAGE = f"""<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
<html><head>
<title>Apache Status</title>
</head><body>
<h1>Apache Server Status for {SECRET}.example.com (via 10.0.0.5)</h1>

<dl><dt>Server Version: Apache/2.4.41 (Ubuntu)</dt>
<dt>Server MPM: event</dt>
</dl>
</body></html>
"""

POSITIVES = [
    ("nginx", LISTING, NGINX, Signature.LISTING_NGINX),
    ("apache", LISTING, APACHE_24, Signature.LISTING_APACHE),
    ("apache-entity", LISTING, APACHE_ENTITY, Signature.LISTING_APACHE),
    ("python", LISTING, PYTHON, Signature.LISTING_PYTHON),
    ("iis", LISTING, IIS, Signature.LISTING_IIS),
    ("status", STATUS, STATUS_PAGE, Signature.APACHE_SERVER_STATUS),
]


# --- Positifs ---


@pytest.mark.parametrize(
    ("body", "signature"),
    [
        ("ref: refs/heads/main\n", Signature.GIT_HEAD_REF),
        ("ref: refs/heads/main", Signature.GIT_HEAD_REF),
        ("ref: refs/heads/feature/x-1.2_y\r\n", Signature.GIT_HEAD_REF),
        ("ref: refs/remotes/origin/HEAD\n", Signature.GIT_HEAD_REF),
        ("ref: refs/tags/v1.0.0\n", Signature.GIT_HEAD_REF),
        ("a" * 40 + "\n", Signature.GIT_HEAD_DETACHED),
        ("0123456789abcdef" * 4, Signature.GIT_HEAD_DETACHED),
    ],
)
def test_a_real_git_head_is_confirmed(body, signature) -> None:
    result = interpret(response(GIT, body, headers={"content-type": "application/octet-stream"}))

    assert result.outcome is Outcome.EXPOSED and result.confidence is Confidence.CONFIRMED
    assert result.signature is signature and result.reason is Reason.SIGNATURE_OBSERVED
    assert result.path == "/.git/HEAD" and result.status_code == 200


@pytest.mark.parametrize(("name", "probe", "body", "signature"), POSITIVES)
def test_real_html_pages_are_confirmed_by_their_structure(name, probe, body, signature) -> None:
    result = html(probe, body)

    assert result.outcome is Outcome.EXPOSED and result.confidence is Confidence.CONFIRMED
    assert result.signature is signature and result.path == PROBE_PATHS[probe]


def test_the_content_type_may_be_absent_or_written_unusually() -> None:
    for headers in (
        {},
        {"content-type": "TEXT/HTML; Charset=UTF-8"},
        {"content-type": "text/html"},
    ):
        result = interpret(response(LISTING, PYTHON, headers=headers))
        assert result.outcome is Outcome.EXPOSED


def test_a_bom_and_a_latin1_page_are_decoded() -> None:
    bom = b"\xef\xbb\xbf" + PYTHON.encode()
    latin = STATUS_PAGE.replace("Ubuntu", "Ubuntu é").encode("latin-1")

    assert interpret(response(LISTING, bom, headers=HTML)).outcome is Outcome.EXPOSED
    result = interpret(
        response(STATUS, latin, headers={"content-type": "text/html; charset=ISO-8859-1"})
    )
    assert result.outcome is Outcome.EXPOSED


# --- Real listings of Apache without sort links ---

#: Pages of the "httpd:2.4" image (2.4.72), saved without a change. The folder has 19 names: spaces,
#: accents, a colon, "&", "%", "#", "?", quotes, a tag, a long name, and one that is not in UTF-8.
APACHE_PAGES = Path(__file__).parents[1] / "fixtures" / "listings"
APACHE_HTML = {"content-type": "text/html;charset=ISO-8859-1"}
#: As installed, then with "IndexOptions FancyIndexing SuppressColumnSorting", then with "HTMLTable"
#: in addition, as in the packages of Debian, Ubuntu and Red Hat.
RECOGNIZED = ["apache-list", "apache-without-sorting", "apache-table-without-sorting"]
#: With "IndexOptions FancyIndexing SuppressColumnSorting SuppressIcon".
NOT_RECOGNIZED = ["apache-without-icons"]
LIST = '<li><a href="report.txt"> report.txt</a></li>'
COLUMNS = "Name                    Last modified      Size  Description"
TITLES = "<th>Name</th><th>Last modified</th><th>Size</th><th>Description</th>"
ICON = '<img src="/a.gif">'
FILE = f'<tr><td>{ICON}</td><td><a href="a">a</a></td></tr>'


def real(name: str) -> str:
    return (APACHE_PAGES / f"{name}.html").read_bytes().decode("latin-1")


def apache(page: str, *, truncated: bool = False, headers: dict | None = None) -> ProbeResult:
    body = page.encode("latin-1")
    return interpret(response(LISTING, body, headers=headers or APACHE_HTML, truncated=truncated))


@pytest.mark.parametrize("name", RECOGNIZED)
def test_a_real_listing_of_apache_without_sort_links_is_exposed(name) -> None:
    result = apache(real(name))

    assert "?C=" not in real(name)
    assert result.outcome is Outcome.EXPOSED and result.confidence is Confidence.CONFIRMED
    assert result.signature is Signature.LISTING_APACHE
    assert result.reason is Reason.SIGNATURE_OBSERVED


@pytest.mark.parametrize("name", NOT_RECOGNIZED)
def test_the_other_listings_of_apache_without_sort_links_are_a_known_limit(name) -> None:
    result = apache(real(name))

    assert result.outcome is Outcome.NOT_EXPOSED and result.confidence is Confidence.POSSIBLE


@pytest.mark.parametrize("name", RECOGNIZED)
def test_a_real_listing_that_is_cut_is_never_said_not_exposed(name) -> None:
    page = real(name)
    first_link = page.index("</a>") + len("</a>")
    # In the list, a link counts once it is whole. In the other forms, its beginning is enough.
    enough = first_link if name == "apache-list" else page.index(">", page.index("<a ")) + 1

    outcomes = [apache(page[:size], truncated=True).outcome for size in range(len(page))]

    assert set(outcomes[:enough]) == {Outcome.INCONCLUSIVE}
    assert set(outcomes[enough:]) == {Outcome.EXPOSED}


@pytest.mark.parametrize("charset", ["utf-8", "iso-8859-1", "windows-1252"])
def test_the_names_of_a_list_are_read_in_the_charset_of_the_page(charset) -> None:
    # Apache writes the bytes of a name as they are, whatever the charset that it announces.
    entry = '<li><a href="%c3%a9t%c3%a9%20%26%20No%c3%abl.txt"> été &amp; Noël.txt</a></li>'
    page = f"<title>Index of /</title><h1>Index of /</h1><ul>{entry}</ul>".encode()

    result = interpret(
        response(LISTING, page, headers={"content-type": f"text/html; charset={charset}"})
    )

    assert result.signature is Signature.LISTING_APACHE


@pytest.mark.parametrize("codec", ["utf-8", "ascii", "latin-1", "cp1252", "iso8859-15"])
def test_an_address_is_decoded_as_the_standard_library_does(codec) -> None:
    generator = random.Random(20261227)
    pieces = ["a", "é", "%", "%2", "%20", "%25", "%c3%a9", "%C3", "%A9", "%e2%82", "%zz", "+", "/"]
    for _ in range(3000):
        text = "".join(generator.choices(pieces, k=generator.randint(1, 8)))
        assert _decoded(text, codec) == unquote(text, encoding=codec), text


@pytest.mark.parametrize(
    "page",
    [
        real("apache-list").replace("</body>", '<ul><li><a href="/a">Home</a></li></ul></body>'),
        real("apache-list").replace("<ul>", '<ul><li><a href="/a">Home</a></li></ul><ul>'),
        real("apache-list").replace("</body>", '<p><a href="/a">Home</a></p></body>'),
        real("apache-without-sorting").replace("<hr>", "\n"),  # IndexOptions SuppressRules
        real("apache-without-sorting").replace("</body>", "<pre>text</pre></body>"),
        real("apache-without-sorting").replace("<pre>", "<pre>text</pre><pre>"),
        re.sub("<tr><th.*<hr>.*\n", "", real("apache-table-without-sorting")),  # SuppressRules
        real("apache-table-without-sorting").replace("<h1>", "<table><tr><td>a</table><h1>"),
        real("apache-table-without-sorting").replace("</body>", "<table></table></body>"),
        real("apache-table-without-sorting").replace('[ICO]">', '[ICO]" />'),  # XHTML
    ],
)
def test_a_real_listing_with_a_small_change_is_still_exposed(page) -> None:
    # Apache can add a README of the site before and after its own list.
    assert apache(page).signature is Signature.LISTING_APACHE


def list_of(*entries: str) -> str:
    items = "".join(entries)
    return f"<title>Index of /</title><h1>Index of /</h1><ul>{items}</ul>"


def columns(content: str) -> str:
    return f"<title>Index of /</title><h1>Index of /</h1><pre>{content}</pre>"


def table(titles: str = TITLES, files: str = FILE) -> str:
    rows = f"<tr><th></th>{titles}</tr>{files}"
    return f"<title>Index of /</title><h1>Index of /</h1><table>{rows}</table>"


@pytest.mark.parametrize(
    "page",
    [
        list_of(),
        list_of("<li>report.txt</li>"),
        list_of('<li><a href="report.txt"> The report</a></li>'),
        list_of(LIST, '<li><a href="contact"> Contact us</a></li>'),
        list_of('<li><a href="contact"> Contact us</a></li>', LIST),
        list_of(LIST, '<li><a href="report.txt"> report.txt and the end of the page'),
        list_of('<li><a href="/report.txt"> /report.txt</a></li>'),
        list_of('<li><a href="docs/report.txt"> docs/report.txt</a></li>'),
        list_of('<li><a href="https://example.com/"> https://example.com/</a></li>'),
        list_of('<li><a href="?page=2"> ?page=2</a></li>'),
        list_of('<li><a href="#part"> #part</a></li>'),
        list_of('<li><a href=""></a></li>'),
        list_of('<li><a href="/"></a></li>'),
        list_of('<li><a href="./"></a></li>'),
        list_of('<li><a href="a%20b.txt"> a%20b.txt</a></li>'),
        list_of(LIST).replace("ul>", "ol>"),
        list_of(LIST).replace("<h1>Index of /</h1>", "<h1>Files</h1>"),
        list_of(LIST).replace("<title>Index of /</title>", "<title>Index of /docs</title>"),
        list_of(LIST).replace("<ul>", "<template><ul>").replace("</ul>", "</ul></template>"),
        columns(f'<img src="/a.gif"> {COLUMNS}<hr>'),
        columns(f'{COLUMNS}<hr><a href="a">a</a>'),
        columns(f'<img src="/a.gif"> {COLUMNS} Owner<hr><a href="a">a</a>'),
        columns('<img src="/a.gif"> Name  Size  Last modified  Description<hr><a href="a">a</a>'),
        columns(f'<a href="a">a</a> <img src="/a.gif"> {COLUMNS}'),
        columns(f'<img src="/a.gif"><hr>{COLUMNS} <a href="a">a</a>'),
        f'{columns(COLUMNS)}<pre><img src="/a.gif"> <a href="a">a</a></pre>',
        f'{columns(f"<img src=/a.gif> {COLUMNS}")}<a href="a">a</a>',
        columns(f'<img src="/a.gif"> {COLUMNS}<hr><a href="a">a</a>').replace("pre>", "div>"),
        columns(f'<img src="/a.gif"> {COLUMNS}<hr><a href="a">a</a>').replace("h1>", "h2>"),
        table(files=""),
        table(files=f"<tr><td>{ICON}</td><td>a</td></tr>"),
        table(files='<tr><td></td><td><a href="a">a</a></td></tr>'),
        table(TITLES + "<th>Owner</th>"),
        table(TITLES.removesuffix("<th>Description</th>")),
        table(TITLES.replace("Last modified", "Last Modified")),
        table("<th>Name</th><th>Size</th><th>Last modified</th><th>Description</th>"),
        table(TITLES.replace("th>", "td>")),
        table(TITLES.replace("<th>Size", "</tr><tr><th>Size")),
        table(TITLES.replace("<th>Size", "</tr></table><table><tr><th>Size")),
        table("", f"<tr>{TITLES}</tr>{FILE}"),
        table(TITLES.replace("Name", '<a href="?name">Name</a>')),
        table(files="") + FILE,
        table(files="") + f"<table>{FILE}</table>",
        table(files=f"<tr><td><table>{FILE}</table></td></tr>"),
        table().replace("table>", "div>"),
        table().replace("h1>", "h2>"),
        table().replace("<title>Index of /</title>", "<title>Index of /docs</title>"),
        table().replace("<table>", "<template><table>").replace("</table>", "</table></template>"),
    ],
)
def test_a_page_that_only_looks_like_a_listing_of_apache_is_not_one(page) -> None:
    result = html(LISTING, page)

    assert result.outcome is Outcome.NOT_EXPOSED and result.reason is Reason.SIGNATURE_ABSENT


def test_the_pages_that_look_like_a_listing_only_miss_one_thing() -> None:
    assert html(LISTING, list_of(LIST)).outcome is Outcome.EXPOSED
    whole = columns(f'<img src="/a.gif"> {COLUMNS}<hr><a href="a">a</a>')
    assert html(LISTING, whole).outcome is Outcome.EXPOSED
    assert html(LISTING, table()).outcome is Outcome.EXPOSED


def test_only_the_last_link_of_a_page_that_is_cut_can_be_unfinished() -> None:
    cut = list_of(LIST).removesuffix("</ul>") + '<li><a href="summary.txt"> summ'
    other = list_of('<li><a href="contact"> Contact us</a></li>', LIST).removesuffix("</ul>")

    assert html(LISTING, cut, truncated=True).outcome is Outcome.EXPOSED
    assert html(LISTING, cut).outcome is Outcome.NOT_EXPOSED
    assert html(LISTING, other, truncated=True).outcome is Outcome.INCONCLUSIVE


# --- Statuts ---


@pytest.mark.parametrize("probe", list(ProbeId))
@pytest.mark.parametrize(
    ("status", "outcome", "reason"),
    [
        (401, Outcome.NOT_EXPOSED, Reason.ACCESS_REFUSED),
        (403, Outcome.NOT_EXPOSED, Reason.ACCESS_REFUSED),
        (404, Outcome.NOT_EXPOSED, Reason.NOT_FOUND),
        (410, Outcome.NOT_EXPOSED, Reason.NOT_FOUND),
        (301, Outcome.INCONCLUSIVE, Reason.REDIRECT_NOT_FOLLOWED),
        (302, Outcome.INCONCLUSIVE, Reason.REDIRECT_NOT_FOLLOWED),
        (307, Outcome.INCONCLUSIVE, Reason.REDIRECT_NOT_FOLLOWED),
        (500, Outcome.ERROR, Reason.SERVER_ERROR),
        (502, Outcome.ERROR, Reason.SERVER_ERROR),
        (204, Outcome.INCONCLUSIVE, Reason.UNEXPECTED_STATUS),
        (206, Outcome.INCONCLUSIVE, Reason.UNEXPECTED_STATUS),
        (400, Outcome.INCONCLUSIVE, Reason.UNEXPECTED_STATUS),
        (405, Outcome.INCONCLUSIVE, Reason.UNEXPECTED_STATUS),
    ],
)
def test_a_status_alone_is_never_an_exposure_even_with_a_signature_in_the_body(
    probe, status, outcome, reason
) -> None:
    body = {GIT: "ref: refs/heads/main\n", STATUS: STATUS_PAGE, LISTING: NGINX}[probe]

    result = interpret(response(probe, body, status, HTML))

    assert result.outcome is outcome and result.reason is reason
    assert result.signature is None
    assert result.confidence in {None, Confidence.PROBABLE}


# --- Faux positifs ---

SOFT_404 = (
    "<html><head><title>Page introuvable</title></head><body><h1>404 Not Found</h1></body></html>"
)
SPA = (
    '<!doctype html><html><head><title>App</title></head><body><div id="root"></div></body></html>'
)
DOC_STATUS = """<html><head><title>mod_status - Apache HTTP Server</title></head><body>
<h1>Apache Module mod_status</h1>
<p>La page affiche Apache Server Status for votre hôte : le titre « Apache Status ».</p>
<pre>&lt;title&gt;Apache Status&lt;/title&gt;
&lt;h1&gt;Apache Server Status for example.com (via 10.0.0.5)&lt;/h1&gt;</pre>
<code>&lt;h1&gt;Apache Server Status for example.com&lt;/h1&gt;</code>
</body></html>"""
DOC_LISTING = """<html><head><title>Module ngx_http_autoindex_module</title></head><body>
<h1>Activer l'autoindex</h1>
<p>Index of / et Directory listing for / apparaissent quand autoindex est activé.</p>
<pre>&lt;h1&gt;Index of /&lt;/h1&gt;&lt;pre&gt;&lt;a href="../"&gt;../&lt;/a&gt;</pre>
</body></html>"""
DOC_STATUS_REAL_TAGS_TEXT_ONLY = (
    "<html><head><title>Apache Status</title></head><body>"
    "<p>Apache Server Status for example.com (via 10.0.0.5)</p></body></html>"
)


@pytest.mark.parametrize(
    ("probe", "body"),
    [
        (STATUS, SOFT_404),
        (LISTING, SOFT_404),
        (STATUS, SPA),
        (LISTING, SPA),
        (STATUS, ""),
        (LISTING, ""),
        (STATUS, DOC_STATUS),
        (LISTING, DOC_LISTING),
        (STATUS, DOC_STATUS_REAL_TAGS_TEXT_ONLY),
        (STATUS, STATUS_PAGE.replace("<h1>", "<h2>").replace("</h1>", "</h2>")),
        (STATUS, STATUS_PAGE.replace("Apache Status", "Status")),
        (STATUS, STATUS_PAGE.replace("Apache Server Status for", "Server Status for")),
        (LISTING, NGINX.replace("Index of /</title>", "Index of /x</title>")),
        (LISTING, NGINX.replace("<h1>Index of /</h1>", "<h1>Index of /private</h1>")),
        (LISTING, NGINX.replace("<h1>Index of /</h1>", "<p>Index of /</p>")),
        (LISTING, NGINX.replace('href="../"', 'href="/"')),
        (LISTING, NGINX.replace("<pre>", "<div>").replace("</pre>", "</div>")),
        (LISTING, PYTHON.replace("<ul>", "<ol>").replace("</ul>", "</ol>")),
        (LISTING, PYTHON.replace("for /</title>", "for /app</title>")),
        (LISTING, IIS.replace("&lt;dir&gt;", "dossier").replace("AM", "")),
        (LISTING, IIS.replace("<pre>", "<div>").replace("</pre>", "</div>")),
        (LISTING, IIS.replace("lab - /</title>", "lab - /x</title>")),
        (LISTING, "<html><head><title>Index of /</title></head><body>Index of /</body></html>"),
    ],
)
def test_pages_without_the_structural_signature_are_not_exposures(probe, body) -> None:
    result = html(probe, body)

    assert result.outcome is Outcome.NOT_EXPOSED and result.reason is Reason.SIGNATURE_ABSENT
    assert result.confidence is Confidence.POSSIBLE and result.signature is None


@pytest.mark.parametrize(
    "body",
    [
        "",
        "<html><body>ref: refs/heads/main</body></html>",
        "ref:refs/heads/main",
        "ref: refs/heads",
        "ref: refs/",
        "ref: refs/heads/../../etc/passwd",
        "ref: refs/heads/.hidden",
        "ref: refs/heads//main",
        " ref: refs/heads/main",
        "﻿ref: refs/heads/main",
        "REF: refs/heads/main",
        "ref: refs/heads/main<script>",
        "ref: refs/heads/ma in",
        "A" * 40,
        "a" * 39,
        "a" * 41,
        "a" * 40 + "x",
        "0123456789ABCDEF" * 4,
        "Not Found",
        '{"error": "not found"}',
        "<!doctype html><title>Page d'accueil</title>",
    ],
)
def test_a_git_head_needs_a_strict_first_line(body) -> None:
    result = interpret(response(GIT, body, headers=HTML))

    assert result.outcome is Outcome.NOT_EXPOSED and result.signature is None


def test_a_head_signature_followed_by_a_page_is_not_trusted() -> None:
    body = "ref: refs/heads/main\n<html><body>Bienvenue</body></html>"

    result = interpret(response(GIT, body, headers=HTML))

    assert result.outcome is Outcome.INCONCLUSIVE and result.reason is Reason.UNEXPECTED_LAYOUT
    assert result.confidence is None and result.signature is None


@pytest.mark.parametrize("probe", [STATUS, LISTING])
@pytest.mark.parametrize(
    "headers",
    [
        {"content-type": "application/json"},
        {"content-type": "text/plain"},
        {"content-type": "image/png"},
        {"content-type": "application/octet-stream"},
        {"content-type": ""},
    ],
)
def test_a_listing_markup_served_as_something_else_is_not_a_listing(probe, headers) -> None:
    body = {STATUS: STATUS_PAGE, LISTING: NGINX}[probe]

    result = interpret(response(probe, body, headers=headers))

    assert result.outcome is Outcome.NOT_EXPOSED and result.reason is Reason.NOT_HTML


# --- HTML hostile ---

INSIDE = [
    ("commentaire", "<!-- {} -->"),
    ("script", "<script>var x = '{}';</script>"),
    ("script html", "<script>document.write('{}')</script>"),
    ("style", "<style>/* {} */</style>"),
    ("textarea", "<textarea>{}</textarea>"),
    ("template", "<template>{}</template>"),
    ("noscript", "<noscript>{}</noscript>"),
    ("svg", "<svg>{}</svg>"),
    ("iframe", "<iframe>{}</iframe>"),
    ("xmp", "<xmp>{}</xmp>"),
]


@pytest.mark.parametrize(("label", "wrapper"), INSIDE, ids=[name for name, _ in INSIDE])
def test_a_signature_hidden_in_inert_content_is_ignored(label, wrapper) -> None:
    page = wrapper.format(NGINX)
    status_page = wrapper.format(STATUS_PAGE)

    assert html(LISTING, page).outcome is Outcome.NOT_EXPOSED
    assert html(STATUS, status_page).outcome is Outcome.NOT_EXPOSED
    assert html(LISTING, wrapper.format(PYTHON)).outcome is Outcome.NOT_EXPOSED


def test_a_title_after_the_body_or_inside_svg_is_not_the_document_title() -> None:
    late = "<html><body><h1>Index of /</h1><title>Index of /</title><pre><a href='../'>x</a></pre>"
    svg = "<html><head><svg><title>Index of /</title></svg></head><body><h1>Index of /</h1></body>"

    assert html(LISTING, late).outcome is Outcome.NOT_EXPOSED
    assert html(LISTING, svg).outcome is Outcome.NOT_EXPOSED


@pytest.mark.parametrize(
    "mutation",
    [
        lambda page: page.replace("</title>", ""),
        lambda page: page.replace("</h1>", ""),
        lambda page: page.replace("<title>", "<title <b>"),
        lambda page: page.replace("<h1>", '<h1 class="a>b" '),
        lambda page: page.replace("<", "<<"),
        lambda page: page.replace(">", ">>"),
        lambda page: "<" * 500 + page,
        lambda page: page + "<" * 500,
        lambda page: "<div>" * 500 + page,
        lambda page: page.replace("<h1>", "<h1><h1>"),
        lambda page: page.replace("<title>", "<title><title>"),
        lambda page: page.replace("<pre>", "<pre><pre><pre>"),
        lambda page: page.replace("</pre>", "</pre></pre></pre>"),
        lambda page: page.replace("<a ", "<a href=> <a "),
        lambda page: page.replace("href=", "HREF ="),
        lambda page: page.replace("<", "&lt;"),
        lambda page: page.replace(" ", "\x0b"),
    ],
)
def test_malformed_and_hostile_markup_never_raises_and_never_invents_a_signature(mutation) -> None:
    for probe, page in (
        (LISTING, NGINX),
        (LISTING, APACHE_24),
        (LISTING, IIS),
        (STATUS, STATUS_PAGE),
    ):
        result = html(probe, mutation(page))

        assert isinstance(result, ProbeResult)
        assert result.outcome in {Outcome.EXPOSED, Outcome.NOT_EXPOSED, Outcome.INCONCLUSIVE}
        if result.outcome is Outcome.EXPOSED:
            assert result.signature is not None  # une page à peine abîmée peut rester valide


def test_random_bytes_and_corrupted_pages_never_raise() -> None:
    generator = random.Random(20261205)
    pages = [NGINX, APACHE_24, PYTHON, IIS, STATUS_PAGE, "ref: refs/heads/main\n"]
    for _ in range(400):
        base = bytearray(generator.choice(pages).encode())
        for _ in range(generator.randint(0, 20)):
            if base:
                base[generator.randrange(len(base))] = generator.randrange(256)
        raw = (
            bytes(base)
            if generator.random() < 0.7
            else generator.randbytes(generator.randint(0, 5000))
        )
        truncated = generator.random() < 0.5
        for probe in ProbeId:
            for headers in (HTML, {}, {"content-type": "text/html; charset=latin-1"}):
                result = interpret(response(probe, raw, headers=headers, truncated=truncated))
                assert isinstance(result.outcome, Outcome)


# --- Troncatures ---


@pytest.mark.parametrize(("name", "probe", "body", "signature"), POSITIVES)
def test_truncation_never_denies_and_never_exposes_before_the_signature_is_complete(
    name, probe, body, signature
) -> None:
    data = body.encode()
    outcomes = []
    for cut in range(len(data) + 1):
        result = interpret(response(probe, data[:cut], headers=HTML, truncated=True))
        outcomes.append(result.outcome)
        assert result.outcome in {Outcome.EXPOSED, Outcome.INCONCLUSIVE}, (name, cut)
        if result.outcome is Outcome.INCONCLUSIVE:
            assert result.reason is Reason.TRUNCATED and result.confidence is None

    first = outcomes.index(Outcome.EXPOSED)
    assert 0 < first <= len(data)  # avant : non concluant ; la signature complète est vue
    assert all(item is Outcome.EXPOSED for item in outcomes[first:])  # après : toujours exposé


def test_the_same_page_truncated_after_a_complete_signature_is_still_exposed() -> None:
    long_page = NGINX + "<!-- " + "x" * 5000 + " -->"
    data = long_page.encode()[:4096]

    result = html(LISTING, data.decode(), truncated=True)

    assert result.outcome is Outcome.EXPOSED and result.truncated is True


def test_a_cut_page_without_signature_is_not_exposed_only_once_its_title_was_read() -> None:
    complete = html(LISTING, SPA)
    cut = html(LISTING, SPA, truncated=True)
    cut_in_the_title = html(LISTING, SPA[: SPA.index("</title>")], truncated=True)

    assert complete.outcome is Outcome.NOT_EXPOSED
    assert cut.outcome is Outcome.NOT_EXPOSED and cut.reason is Reason.SIGNATURE_ABSENT
    assert cut.confidence is Confidence.POSSIBLE and cut.truncated is True
    assert cut_in_the_title.outcome is Outcome.INCONCLUSIVE
    assert cut_in_the_title.reason is Reason.TRUNCATED


def test_a_multibyte_character_cut_at_the_end_is_not_an_error() -> None:
    page = (NGINX + "é" * 10).encode()
    cut = page[:-1]  # coupe la dernière lettre accentuée en deux octets

    result = interpret(response(LISTING, cut, headers=HTML, truncated=True))

    assert result.outcome is Outcome.EXPOSED


def test_a_truncated_git_head() -> None:
    no_line_break = interpret(response(GIT, b"A" * 4096, truncated=True))
    visible_first_line = interpret(response(GIT, b"<html>\n" + b"A" * 4000, truncated=True))
    long_no_break = interpret(response(GIT, b"A" * 400))
    signature_then_junk = interpret(
        response(GIT, b"ref: refs/heads/main\n" + b"A" * 4000, truncated=True)
    )

    assert (
        no_line_break.outcome is Outcome.INCONCLUSIVE and no_line_break.reason is Reason.TRUNCATED
    )
    assert visible_first_line.outcome is Outcome.NOT_EXPOSED
    assert long_no_break.outcome is Outcome.INCONCLUSIVE
    assert signature_then_junk.outcome is Outcome.INCONCLUSIVE
    assert signature_then_junk.reason is Reason.UNEXPECTED_LAYOUT


# --- Truncated pages: the title can rule every signature out, whatever follows ---

SETTLED = {
    "title": "<html><head><title>Home</title>",
    "title with attributes": '<html><head><TITLE lang="en">Home</TITLE >',
    "empty title": "<title></title>",
    "title with an entity": "<title>Tom &amp; Jerry</title>",
    "title close to a listing": "<title>Index of /files</title>",
    "body without a title": "<html><head></head><body>",
    "listing title after the body": '<html><body class="x"><title>Index of /</title>',
    "second title": "<title>Home</title><title>Index of /</title><h1>Index of /</h1>",
    "listing title in a comment": "<!-- <title>Index of /</title> --><title>Home</title>",
    "listing title in a script": "<script>'<title>Index of /</title>'</script><title>Home</title>",
    "listing title in an SVG": "<svg><title>Index of /</title></svg><title>Home</title>",
    "tag cut after the title": '<title>Home</title><meta content="a',
    "section cut after the title": "<title>Home</title><![",
    "comment closed at once after the title": "<title>Home</title><!-->",
    "malformed section before the title": "<![ x]><title>Home</title>",
}
OPEN = {
    "nothing": "",
    "no title yet": "<!doctype html><html><head><meta charset='utf-8'>",
    "title cut": "<title>Home",
    "end of the title cut": "<title>Home</title",
    "body inside an unfinished title": "<title>Home<body>",
    "title in an open comment": "<!-- <b> <title>Home</title><body>",
    "title in an open script": "<script>a='<title>Home</title><body>'",
    "title in an open SVG": "<svg><title>Home</title>",
    "title of an SVG only": "<svg><title>Home</title></svg>",
    "body inside a noscript": "<noscript><body></noscript>",
    "body tag cut": '<html><body class="x',
    "double quote left open before the title": '<p a ="> <title>Home</title><body>',
    "single quote left open before the title": "<p a ='> <title>Home</title><body>",
    "quote left open in the body tag": '<body a ="> <p>text</p>',
}


@pytest.mark.parametrize("probe", [STATUS, LISTING])
@pytest.mark.parametrize("name", SETTLED)
def test_a_cut_page_is_not_exposed_when_its_title_is_settled(probe, name) -> None:
    result = html(probe, SETTLED[name], truncated=True)

    assert result.outcome is Outcome.NOT_EXPOSED and result.reason is Reason.SIGNATURE_ABSENT
    assert result.confidence is Confidence.POSSIBLE and result.signature is None
    assert result.truncated is True


@pytest.mark.parametrize("probe", [STATUS, LISTING])
@pytest.mark.parametrize("name", OPEN)
def test_a_cut_page_is_inconclusive_while_its_title_can_still_change(probe, name) -> None:
    result = html(probe, OPEN[name], truncated=True)

    assert result.outcome is Outcome.INCONCLUSIVE and result.reason is Reason.TRUNCATED
    assert result.confidence is None


@pytest.mark.parametrize(
    ("probe", "other", "title"),
    [
        (LISTING, STATUS, "Index of /"),
        (LISTING, STATUS, "Index of &#47;"),
        (LISTING, STATUS, "\n  Index  of /\n"),
        (LISTING, STATUS, "Directory listing for /"),
        (LISTING, STATUS, "lab - /"),
        (STATUS, LISTING, "Apache Status"),
    ],
)
def test_the_title_of_a_signature_leaves_a_cut_page_inconclusive(probe, other, title) -> None:
    page = f"<html><head><title>{title}</title></head><body><p>text</p>"

    assert html(probe, page, truncated=True).reason is Reason.TRUNCATED
    assert html(probe, page).outcome is Outcome.NOT_EXPOSED
    # The other probe looks for other signatures: this title rules them out.
    assert html(other, page, truncated=True).outcome is Outcome.NOT_EXPOSED


BOTH = {STATUS, LISTING}
#: Ordinary or hostile pages, all without a signature, and the probes for which some cut of the page
#: is enough to conclude.
CORPUS = [
    (SPA, BOTH),
    (SOFT_404, BOTH),
    (DOC_STATUS, BOTH),
    (DOC_LISTING, BOTH),
    ("<html><head><title>Déjà vu – é</title></head><body>é</body></html>", BOTH),
    ("<html><head></head><body><h1>Index of /</h1><title>Index of /</title></body></html>", BOTH),
    ("<head><!-- <b> <title>Old</title> <body> --><title>Home</title></head><body>", BOTH),
    ("<head><script>a='<title>x</title><body>'</script><title>Home</title></head><body>", BOTH),
    ("<head><svg><title>icon</title><body></svg><title>Home</title></head><body>", BOTH),
    ("<head><meta content='a > b' name=\"d\"><title lang=en>Home</title></head><body>", BOTH),
    ("<head><title>A &amp; B &lt; C</title></head><body>&amp;</body>", BOTH),
    ('<head><p a ="> <title>Home</title></head><body> text', set()),
    ("<head><p a ='> <title>Home</title></head><body> text", set()),
    ('<head></head><body a ="> <p>text</p>', set()),
    ("<head><title>Index of /</title></head><body>Index of /</body>", {STATUS}),
]
#: What closes an unfinished comment, tag, quote, script, SVG or title at the cut.
CLOSERS = ("", ">", '">', "'>", '" b="', "' b='", "-->", "</script>", "</svg>", "</title>", "tle>")
LISTING_BODY = "<title>Index of /</title><h1>Index of /</h1><pre><a href='../'>../</a></pre>"
#: "Home" then this title would give "Home - /", the title of an IIS listing.
IIS_BODY = IIS[IIS.index("<body>") :].replace("lab - /", "Home - /")
STATUS_BODY = STATUS_PAGE[STATUS_PAGE.index("<title>") :]
HOSTILE = {LISTING: (LISTING_BODY, " - /</title>" + IIS_BODY), STATUS: (STATUS_BODY,)}


@pytest.mark.parametrize("probe", [STATUS, LISTING])
@pytest.mark.parametrize(("page", "probes"), CORPUS)
def test_a_cut_page_never_denies_what_a_longer_page_exposes(probe, page, probes) -> None:
    data = page.encode()
    concluded = 0
    for cut in range(len(data) + 1):
        result = interpret(response(probe, data[:cut], headers=HTML, truncated=True))
        assert result.outcome in {Outcome.NOT_EXPOSED, Outcome.INCONCLUSIVE}
        if result.outcome is Outcome.INCONCLUSIVE:
            continue
        concluded += 1
        for closer in CLOSERS:
            for hostile in HOSTILE[probe]:
                longer = data[:cut] + (closer + hostile).encode()
                assert (
                    interpret(response(probe, longer, headers=HTML)).outcome is not Outcome.EXPOSED
                ), (cut, closer)

    assert html(probe, page).outcome is Outcome.NOT_EXPOSED
    assert (concluded > 0) is (probe in probes)


@pytest.mark.parametrize("probe", [STATUS, LISTING])
@pytest.mark.parametrize(
    "page", ["<!--><title>Home</title>", "<!--><body>", "<!---><title>Home</title>"]
)
def test_a_comment_closed_at_once_never_hides_what_follows(probe, page) -> None:
    # Depending on the version of Python, "<!-->" is a whole comment, or only as long as no "-->"
    # follows. The cut page is then conclusive or not: only the property is the same everywhere.
    cut = html(probe, page, truncated=True).outcome
    longer = {
        html(probe, page + closer + hostile).outcome
        for closer in (*CLOSERS, "--!>", " text -->")
        for hostile in HOSTILE[probe]
    }

    assert cut in {Outcome.NOT_EXPOSED, Outcome.INCONCLUSIVE}
    assert not (cut is Outcome.NOT_EXPOSED and Outcome.EXPOSED in longer)


def test_random_cut_pages_never_deny_what_a_longer_page_exposes() -> None:
    generator = random.Random(20261224)
    pieces = [*SETTLED.values(), *OPEN.values(), *CLOSERS, "<head>", "<body>", '</p a =">', "&am"]
    pieces += ["<!-->", "<!--->", "<![ x]>", "<![x"]
    outcomes = set()
    for _ in range(1500):
        start = "".join(generator.choices(pieces, k=generator.randint(1, 4)))
        for probe, bodies in HOSTILE.items():
            cut = html(probe, start, truncated=True)
            outcomes.add(cut.outcome)
            if cut.outcome is Outcome.NOT_EXPOSED:
                for closer in CLOSERS[:7]:  # up to "-->"
                    longer = html(probe, start + closer + bodies[0])
                    assert longer.outcome is Outcome.NOT_EXPOSED, start

    assert outcomes == {Outcome.NOT_EXPOSED, Outcome.INCONCLUSIVE}


# --- Charset et contenu non texte ---


def test_non_text_and_undecodable_content_is_inconclusive() -> None:
    binary = html(LISTING, b"\x89PNG\r\n\x1a\n\x00\x00".decode("latin-1"))
    nul = interpret(response(STATUS, NGINX.encode() + b"\x00", headers=HTML))
    bad_utf8 = interpret(response(LISTING, b"<html>\xff\xfe\xfa</html>", headers=HTML))
    utf16 = interpret(
        response(
            LISTING,
            NGINX.encode("utf-16"),
            headers={"content-type": "text/html; charset=utf-16"},
        )
    )
    unknown = interpret(
        response(LISTING, NGINX, headers={"content-type": "text/html; charset=x-inconnu"})
    )

    assert (binary.reason, nul.reason) == (Reason.BINARY_CONTENT, Reason.BINARY_CONTENT)
    assert bad_utf8.reason is Reason.UNDECODABLE
    assert utf16.reason is Reason.BINARY_CONTENT  # les octets nuls d'UTF-16 sont refusés d'abord
    assert unknown.reason is Reason.UNSUPPORTED_CHARSET
    assert all(item.outcome is Outcome.INCONCLUSIVE for item in (binary, nul, bad_utf8, unknown))


def test_an_unsupported_charset_without_nul_bytes_is_inconclusive() -> None:
    result = interpret(
        response(LISTING, NGINX, headers={"content-type": "text/html; charset=shift_jis"})
    )

    assert result.reason is Reason.UNSUPPORTED_CHARSET


# --- Required titles ---


def test_every_html_signature_has_a_required_title() -> None:
    titles = [signature for required in _REQUIRED_TITLES.values() for signature in required]

    assert len(titles) == len(set(titles))
    assert set(titles) == set(Signature) - {Signature.GIT_HEAD_REF, Signature.GIT_HEAD_DETACHED}


# --- Aucune valeur sensible ---


def test_results_never_contain_any_value_from_the_body(caplog) -> None:
    caplog.set_level(logging.DEBUG)
    bodies = [(LISTING, NGINX), (LISTING, APACHE_24), (LISTING, PYTHON), (LISTING, IIS)]
    bodies += [(STATUS, STATUS_PAGE), (GIT, f"ref: refs/heads/{SECRET}\n")]

    for probe, body in bodies:
        result = html(probe, body)
        assert result.outcome is Outcome.EXPOSED
        assert (SECRET in repr(result)) is False
        assert (SECRET in str(dataclasses.asdict(result))) is False
        assert {field.name for field in dataclasses.fields(result)} == {
            "probe_id", "path", "status_code", "outcome", "confidence", "signature", "reason",
            "truncated",
        }  # fmt: skip
    assert (SECRET in caplog.text) is False
    assert caplog.records == []


def test_an_error_in_a_page_does_not_leak_it_either() -> None:
    result = html(LISTING, SECRET + "\xff" * 3)
    assert (SECRET in repr(result)) is False


def test_a_result_is_immutable_and_interpretation_is_deterministic() -> None:
    first = html(LISTING, NGINX)
    second = html(LISTING, NGINX)

    assert first == second and hash(first) == hash(second)
    with pytest.raises(dataclasses.FrozenInstanceError):
        first.outcome = Outcome.NOT_EXPOSED  # type: ignore[misc]


# --- Échec de sonde et couverture des états ---


@pytest.mark.parametrize("probe", list(ProbeId))
def test_a_probe_that_failed_is_an_error_without_response(probe) -> None:
    result = failed(probe)

    assert result.outcome is Outcome.ERROR and result.reason is Reason.PROBE_FAILED
    assert result.status_code is None and result.confidence is None and result.signature is None
    assert result.path == PROBE_PATHS[probe]


def test_every_outcome_reason_and_signature_is_reachable() -> None:
    results = [html(probe, body) for _, probe, body, _ in POSITIVES]
    results += [
        interpret(response(GIT, "ref: refs/heads/main")),
        interpret(response(GIT, "a" * 40)),
    ]
    results += [
        interpret(response(p, "x", status)) for p in ProbeId for status in (401, 404, 302, 500, 204)
    ]
    results += [html(LISTING, SPA), html(LISTING, "<html>", truncated=True)]
    results += [failed(GIT, reason) for reason in sorted(FAILURE_REASONS)]
    results += [interpret(response(GIT, "ref: refs/heads/main\nx"))]
    results += [interpret(response(LISTING, "x", headers={"content-type": "image/png"}))]
    results += [interpret(response(LISTING, b"\x00", headers=HTML))]
    results += [interpret(response(LISTING, b"\xff", headers=HTML))]
    results += [
        interpret(response(LISTING, b"x", headers={"content-type": "text/html; charset=zz"}))
    ]

    assert {item.outcome for item in results} == set(Outcome)
    assert {item.reason for item in results} == set(Reason)
    assert {item.signature for item in results if item.signature} == set(Signature)


def test_nested_inert_containers_stay_inert_until_the_outer_one_closes() -> None:
    nested = f"<noscript><template><svg></svg></template>{NGINX}</noscript>"

    assert html(LISTING, nested).outcome is Outcome.NOT_EXPOSED
    assert html(LISTING, nested + PYTHON).outcome is Outcome.EXPOSED  # une vraie page suit


@pytest.mark.parametrize("reason", sorted(FAILURE_REASONS))
def test_every_failure_reason_is_an_error_without_response(reason) -> None:
    result = failed(ProbeId.SERVER_STATUS, reason)

    assert result.outcome is Outcome.ERROR and result.reason is reason
    assert result.status_code is None and result.signature is None


@pytest.mark.parametrize("reason", [Reason.SIGNATURE_OBSERVED, Reason.NOT_FOUND, Reason.TRUNCATED])
def test_a_response_reason_cannot_describe_a_failed_probe(reason) -> None:
    with pytest.raises(ValueError, match="Unknown failure reason"):
        failed(ProbeId.GIT_HEAD, reason)
