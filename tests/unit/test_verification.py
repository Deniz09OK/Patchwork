"""Vérification de propriété : sans réseau réel, avec résolveur et transport factices.

Le jeton ne doit jamais apparaître dans une sortie de test : les assertions sont booléennes.
"""

import gzip
import logging
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from patchwork.safety.errors import InvalidTargetError, NonPublicAddressError
from patchwork.safety.ownership import (
    ChallengeStore,
    Origin,
    OwnershipMethod,
    OwnershipProof,
)
from patchwork.safety.verification import (
    FILE_PATH,
    PAGE_LIMIT_BYTES,
    Outcome,
    RefusalReason,
    VerificationRefused,
    home_leads_to_another_page,
    verify_ownership,
)
from tests.fakes import FakeResolver, RecordingTransport, give_up_on_sections

T0 = datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)
TOKEN = "Tk3n-" + "A" * 38
PUBLIC = "93.184.216.34"
HOME = "https://example.com"
# Selon la version de Python, html.parser voit ces contenus comme du texte (absent) ou des balises.
TEXT_ONLY = object()


class Clock:
    def __init__(self, moment: datetime = T0) -> None:
        self.moment = moment

    def __call__(self) -> datetime:
        return self.moment


def contains(haystack: object, needle: str = TOKEN) -> bool:
    return needle in str(haystack)


def setup_store(tmp_path: Path, origin: str = HOME, clock: Clock | None = None) -> ChallengeStore:
    store = ChallengeStore(
        tmp_path / "challenges.json", clock=clock or Clock(), token_factory=lambda: TOKEN
    )
    store.issue(Origin.parse(origin))
    return store


def page(head: str = "", body: str = "<p>Bonjour</p>", *, with_head_tags: bool = True) -> str:
    inner = f"<head><title>x</title>{head}</head>" if with_head_tags else head
    return f"<!doctype html><html>{inner}<body>{body}</body></html>"


def meta(token: str = TOKEN, name: str = "patchwork-verify") -> str:
    return f'<meta name="{name}" content="{token}">'


def served(table: dict[str, object]) -> RecordingTransport:
    """Sert les chemins du tableau (str, bytes ou httpx.Response) ; 404 sinon."""

    def handler(request: httpx.Request) -> httpx.Response:
        item = table.get(request.url.path)
        if item is None:
            return httpx.Response(404)
        if isinstance(item, httpx.Response):
            return item
        return httpx.Response(200, content=item if isinstance(item, bytes) else str(item).encode())

    return RecordingTransport(handler)


async def verify(
    store: ChallengeStore,
    transport: RecordingTransport,
    *,
    origin: str = HOME,
    addresses: tuple[str, ...] = (PUBLIC,),
    allow_private: bool = False,
    exempt_loopback: bool = True,
    clock: Clock | None = None,
) -> OwnershipProof:
    return await verify_ownership(
        store,
        Origin.parse(origin),
        allow_private=allow_private,
        resolver=FakeResolver(addresses),
        transport=transport,
        exempt_loopback=exempt_loopback,
        clock=clock or Clock(),
    )


async def refused(*arguments, **options) -> VerificationRefused:
    with pytest.raises(VerificationRefused) as error:
        await verify(*arguments, **options)
    return error.value


# --- Succès ---


@pytest.mark.asyncio
async def test_a_published_file_proves_ownership_with_a_single_request(tmp_path) -> None:
    store = setup_store(tmp_path)
    transport = served({FILE_PATH: TOKEN})

    proof = await verify(store, transport)

    assert isinstance(proof, OwnershipProof)
    assert proof.method is OwnershipMethod.WELL_KNOWN and proof.status == "verified"
    assert proof.origin == Origin.parse(HOME)
    assert proof.pinned_addresses == (PUBLIC,)
    assert proof.verified_at == T0
    assert proof.expires_at == T0 + timedelta(hours=24)
    assert proof.fingerprint == store.get(Origin.parse(HOME)).fingerprint
    assert [request.url.path for request in transport.requests] == [FILE_PATH]


@pytest.mark.asyncio
@pytest.mark.parametrize("content", [f"{TOKEN}\n", f"{TOKEN}\r\n", f"  {TOKEN}  \n\n"])
async def test_surrounding_whitespace_and_newlines_are_tolerated_in_the_file(
    tmp_path, content
) -> None:
    proof = await verify(setup_store(tmp_path), served({FILE_PATH: content}))

    assert proof.method is OwnershipMethod.WELL_KNOWN


@pytest.mark.asyncio
async def test_a_meta_tag_in_the_head_proves_ownership_after_the_file_check(tmp_path) -> None:
    transport = served({"/": page(meta())})

    proof = await verify(setup_store(tmp_path), transport)

    assert proof.method is OwnershipMethod.META
    assert [request.url.path for request in transport.requests] == [
        FILE_PATH,
        "/",
    ]  # fichier d'abord


@pytest.mark.asyncio
async def test_the_file_has_priority_and_the_page_is_not_requested(tmp_path) -> None:
    transport = served({FILE_PATH: TOKEN, "/": page(meta())})

    proof = await verify(setup_store(tmp_path), transport)

    assert proof.method is OwnershipMethod.WELL_KNOWN
    assert len(transport.requests) == 1


@pytest.mark.asyncio
async def test_a_wrong_file_falls_back_to_a_valid_meta_tag(tmp_path) -> None:
    transport = served({FILE_PATH: "autre-jeton", "/": page(meta())})

    proof = await verify(setup_store(tmp_path), transport)

    assert proof.method is OwnershipMethod.META and len(transport.requests) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "markup",
    [
        '<META NAME="Patchwork-Verify" CONTENT="{token}">',
        '<meta content="{token}" name="patchwork-verify"/>',
        "<meta name='patchwork-verify' content='{token}' >",
        '<meta name="patchwork-verify" content="{token}" content="autre">',  # le premier gagne
    ],
)
async def test_meta_syntax_variants_that_browsers_read_the_same_way(tmp_path, markup) -> None:
    html = page(markup.format(token=TOKEN))

    proof = await verify(setup_store(tmp_path), served({"/": html}))

    assert proof.method is OwnershipMethod.META


# --- Échecs de preuve ---


@pytest.mark.asyncio
async def test_nothing_published_is_refused_after_at_most_two_requests(tmp_path) -> None:
    transport = served({})

    error = await refused(setup_store(tmp_path), transport)

    assert error.reason is RefusalReason.NOT_PROVEN and not error.infrastructure
    assert [outcome for _, outcome in error.attempts] == [Outcome.ABSENT, Outcome.ABSENT]
    assert len(transport.requests) == 2


@pytest.mark.asyncio
async def test_a_wrong_token_is_refused_in_both_methods(tmp_path) -> None:
    transport = served({FILE_PATH: "faux", "/": page(meta("faux"))})

    error = await refused(setup_store(tmp_path), transport)

    assert error.reason is RefusalReason.NOT_PROVEN
    assert [outcome for _, outcome in error.attempts] == [Outcome.MISMATCH, Outcome.MISMATCH]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "content",
    [
        f"{TOKEN} et du texte",
        f"{TOKEN}\nautre ligne",
        f"x{TOKEN}",
        TOKEN[:-1],
        "",
        "﻿" + TOKEN,
        TOKEN.lower(),
    ],
)
async def test_file_content_must_be_exactly_the_token(tmp_path, content) -> None:
    error = await refused(setup_store(tmp_path), served({FILE_PATH: content}))

    assert error.attempts[0][1] is Outcome.MISMATCH


@pytest.mark.asyncio
async def test_a_file_that_is_not_utf8_is_a_mismatch(tmp_path) -> None:
    error = await refused(setup_store(tmp_path), served({FILE_PATH: b"\xff\xfe\x00binaire"}))

    assert error.attempts[0][1] is Outcome.MISMATCH


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("label", "html", "outcome"),
    [
        ("hors du head", page(body=meta()), Outcome.NOT_IN_HEAD),
        ("sans balise head", page(meta(), with_head_tags=False), Outcome.NOT_IN_HEAD),
        ("après le head", f"<html><head></head>{meta()}<body></body></html>", Outcome.NOT_IN_HEAD),
        ("dans un commentaire", page("<!-- " + meta() + " -->"), Outcome.ABSENT),
        ("dans un script", page(f"<script>var x = '{meta()}';</script>"), Outcome.ABSENT),
        ("dans noscript", page(f"<noscript>{meta()}</noscript>"), Outcome.NOT_IN_HEAD),
        ("dans template", page(f"<template>{meta()}</template>"), Outcome.NOT_IN_HEAD),
        ("dans title", page(f"<title>{meta()}</title>"), TEXT_ONLY),
        ("dans textarea", page(f"<textarea>{meta()}</textarea>"), TEXT_ONLY),
        ("dupliquée", page(meta() + meta()), Outcome.AMBIGUOUS),
        ("dupliquée dont une fausse", page(meta("faux") + meta()), Outcome.AMBIGUOUS),
        ("sans contenu", page('<meta name="patchwork-verify">'), Outcome.AMBIGUOUS),
        ("contenu vide", page('<meta name="patchwork-verify" content="">'), Outcome.AMBIGUOUS),
        ("espaces autour", page(meta(f" {TOKEN} ")), Outcome.MISMATCH),
        ("jeton tronqué", page(meta(TOKEN[:-1])), Outcome.MISMATCH),
        ("autre nom", page(meta(name="patchwork-verify-2")), Outcome.ABSENT),
        ("autre nom proche", page(meta(name="patchwork_verify")), Outcome.ABSENT),
        (
            "propriété et non name",
            page(f'<meta property="patchwork-verify" content="{TOKEN}">'),
            Outcome.ABSENT,
        ),
        ("meta sans nom", page('<meta charset="utf-8">'), Outcome.ABSENT),
        ("page vide", "", Outcome.ABSENT),
    ],
)
async def test_unsafe_or_malformed_meta_tags_never_prove_ownership(
    tmp_path, label, html, outcome
) -> None:
    error = await refused(setup_store(tmp_path), served({"/": html}))

    expected = {Outcome.ABSENT, Outcome.NOT_IN_HEAD} if outcome is TEXT_ONLY else {outcome}
    assert error.attempts[1][1] in expected, label


@pytest.mark.asyncio
@pytest.mark.parametrize("simulated", [False, True])
@pytest.mark.parametrize(
    ("html", "outcome"),
    [
        (page(f"<![ {meta()} ]>"), Outcome.ABSENT),
        (page(f"<![x[ {meta()} ]]>"), Outcome.ABSENT),
        (page(f"<![- {meta()}"), Outcome.ABSENT),
        (page("<![ x]>", body=f"<![ x]>{meta()}"), Outcome.NOT_IN_HEAD),
        (f"<html><head></head><![ x]>{meta()}<body></body></html>", Outcome.NOT_IN_HEAD),
        (page(f"<![ x]><noscript><![ x]>{meta()}</noscript>"), Outcome.NOT_IN_HEAD),
        (page(f"<![ x]>{meta()}<![ x]>{meta()}"), Outcome.AMBIGUOUS),
    ],
)
async def test_a_malformed_section_never_helps_to_prove_ownership(
    monkeypatch, tmp_path, html, outcome, simulated
) -> None:
    if simulated:
        give_up_on_sections(monkeypatch)

    error = await refused(setup_store(tmp_path), served({"/": html}))

    assert error.attempts[1][1] is outcome


@pytest.mark.asyncio
@pytest.mark.parametrize("simulated", [False, True])
@pytest.mark.parametrize("section", ["<![ x]>", "<![x>", "<![->", "<![ <b>"])
async def test_a_valid_tag_after_a_malformed_section_of_the_head_is_accepted(
    monkeypatch, tmp_path, section, simulated
) -> None:
    if simulated:
        give_up_on_sections(monkeypatch)

    proof = await verify(setup_store(tmp_path), served({"/": page(section + meta())}))

    assert proof.method is OwnershipMethod.META


UNFINISHED = ["<!-- old <b>x</b> ", "<!--", "<a x='<b>x</b>", "<![CDATA[ <b>x</b> "]


@pytest.mark.asyncio
@pytest.mark.parametrize("start", UNFINISHED)
async def test_a_tag_after_unfinished_markup_never_proves_ownership(tmp_path, start) -> None:
    for html in (f"<head>{start}{meta()}", page(f"{start}{meta()}")):
        error = await refused(setup_store(tmp_path), served({"/": html}))

        assert error.attempts[1][1] is Outcome.ABSENT


@pytest.mark.asyncio
@pytest.mark.parametrize("start", UNFINISHED)
async def test_a_valid_tag_before_unfinished_markup_is_accepted(tmp_path, start) -> None:
    html = page(f"{meta()}{start}{meta('another')}")

    proof = await verify(setup_store(tmp_path), served({"/": html}))

    assert proof.method is OwnershipMethod.META


@pytest.mark.asyncio
async def test_a_tag_injected_into_user_content_after_the_head_is_ignored(tmp_path) -> None:
    comment = f"<div class='commentaire'>{meta()}</div>"

    error = await refused(setup_store(tmp_path), served({"/": page(body=comment)}))

    assert error.attempts[1][1] is Outcome.NOT_IN_HEAD


@pytest.mark.asyncio
async def test_a_second_head_after_the_body_does_not_reopen_the_header(tmp_path) -> None:
    html = f"<html><head></head><body></body><head>{meta()}</head></html>"

    error = await refused(setup_store(tmp_path), served({"/": html}))

    assert error.attempts[1][1] is Outcome.NOT_IN_HEAD


# --- The head is read as a browser reads it ---

BEFORE_THE_TAG = {
    "a doctype and spaces": "<!DOCTYPE html>\n<html lang='en'>\n\t<head>\n  ",
    "the mark of UTF-8": "\ufeff<!DOCTYPE html><html><head>",
    "an XML declaration": '<?xml version="1.0"?><html><head>',
    "a comment before the head": "<!-- a > b --><html><!-- c --><head>",
    "the usual elements": (
        "<head><meta charset=utf-8><title>A &amp; B < C</title><base href='/'>"
        '<link rel="stylesheet" href="/a.css"><style>a > b { color: red }</style>'
    ),
    "a script": "<head><script>if (a < b) { document.write('<p>text</p>'); }</script>",
    "a script for old browsers": "<head><script><!--\nvar a = 1;\n//--></script>",
    "a condition for one browser": (
        '<head><!--[if lt IE 9]><script src="/old.js"></script><p>text</p><![endif]-->'
    ),
    "an image without scripts": '<head><noscript><img src="/a.png" alt=""><p>text</p></noscript>',
    "a part for browsers without frames": "<head><noframes><p>text</p></noframes>",
    "slashes at the end": "<head><meta charset=utf-8 /><link rel='icon' href='/a.ico' />",
    "a second head": "<head><head>",
    "end tags without a beginning": "<head></p></title></link></svg></noscript></template>",
}


@pytest.mark.asyncio
@pytest.mark.parametrize("beginning", BEFORE_THE_TAG.values(), ids=BEFORE_THE_TAG)
async def test_a_tag_after_what_a_head_can_hold_is_accepted(tmp_path, beginning: str) -> None:
    html = f"{beginning}{meta()}</head><body><p>text</p></body></html>"

    proof = await verify(setup_store(tmp_path), served({"/": html}))

    assert proof.method is OwnershipMethod.META


NOT_IN_THE_HEAD = {
    "a text": "<html><head>text",
    "a space that HTML does not ignore": "<html><head>&nbsp;",
    "a paragraph": "<html><head><p>text",
    "an image": "<html><head><img src='/a.png'>",
    "an unknown element": "<html><head><my-element>",
    "an element that is closed": "<html><head><div></div>",
    "a zone that a head cannot hold": "<html><head><svg></svg>",
    "a field": "<html><head><textarea></textarea>",
    "a list of choices": "<html><head><select></select>",
    "a template": "<html><head><template></template>",
    "the end of the body": "<html><head></body>",
    "the end of the page": "<html><head></html>",
    "the end of a line": "<html><head></br>",
    "a text before the head": "text<html><head>",
    "an element before the head": "<html><title>a</title><head>",
    "an element without a text before the head": "<html><p><head>",
    "an element of the head before the head": "<html><link rel='icon' href='/a.ico'><head>",
    "the end of the head before its beginning": "<html></head><head>",
    "a head in the text of the page": "<html><p>text<head>",
    "no head": "<html>",
}
IN_A_ZONE = {
    "a title": "<head><title></svg>",
    "a style": "<head><style></title>",
    "a part without scripts": "<head><noscript></svg></template>",
    "a part without frames": "<head><noframes></noscript>",
    "a title with a slash": "<head><title/>",
    "a title with a space in its end tag": "<head><title>a</ title>",
    "a script with a slash": "<head><script src='/a.js'/>",
    # A browser ends these zones or these comments earlier, and the head at the text that follows.
    "a comment in a title": "<head><title><!--</title>text--></title>",
    "an attribute in a title": '<head><title><a href="</title>text"></title>',
    "a comment without scripts": "<head><noscript><!--</noscript>text--></noscript>",
    "a script without scripts": ('<head><noscript><script>"</noscript>text"</script></noscript>'),
    "an empty comment": "<head><!-->text-->",
    "an empty comment with a hyphen": "<head><!--->text-->",
    "a comment with another end": "<head><!--a--!>text-->",
    "a section": "<head><![CDATA[>text]]>",
}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "beginning",
    [*NOT_IN_THE_HEAD.values(), *IN_A_ZONE.values()],
    ids=[*NOT_IN_THE_HEAD, *IN_A_ZONE],
)
async def test_a_tag_that_a_browser_does_not_put_in_the_head_proves_nothing(
    tmp_path, beginning: str
) -> None:
    transport = served({"/": f"{beginning}{meta()}</head><body></body></html>"})

    error = await refused(setup_store(tmp_path), transport)

    # Versions of Python do not all see the tag as one inside a title: this changes the message.
    expected = (
        {Outcome.NOT_IN_HEAD, Outcome.ABSENT} if "<head>" in beginning else {Outcome.NOT_IN_HEAD}
    )
    assert error.attempts[1][1] in expected
    assert error.reason is RefusalReason.NOT_PROVEN and len(transport.requests) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("beginning", NOT_IN_THE_HEAD.values(), ids=NOT_IN_THE_HEAD)
async def test_a_tag_that_is_not_in_the_head_leads_to_the_file(tmp_path, beginning: str) -> None:
    html = f"{beginning}{meta()}</head><body></body></html>"

    error = await refused(setup_store(tmp_path), served({"/": html}))

    assert error.attempts[1][1] is Outcome.NOT_IN_HEAD
    assert str(error).endswith(f". Publish the file {FILE_PATH} instead of the tag")
    assert contains(str(error)) is False


# --- The page is one that a browser shows ---


def page_with(**headers: str) -> httpx.Response:
    fields = {name.replace("_", "-"): value for name, value in headers.items()}
    return httpx.Response(200, headers=fields, content=page(meta()).encode())


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"content_type": "text/html"},
        {"content_type": "Text/HTML ; charset=utf-8"},
        {"content_type": "text/html", "content_disposition": "inline"},
        {"content_disposition": 'Inline; filename="a.html"'},
    ],
)
async def test_a_tag_in_a_page_that_a_browser_shows_is_accepted(tmp_path, headers) -> None:
    proof = await verify(setup_store(tmp_path), served({"/": page_with(**headers)}))

    assert proof.method is OwnershipMethod.META


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "headers",
    [
        {"content_type": "text/plain"},
        {"content_type": "text/plain; charset=text/html"},
        {"content_type": "application/json"},
        {"content_type": "application/xhtml+xml"},
        {"content_type": "text/html, text/plain"},
        {"content_type": ""},
        {"content_type": "text/html", "content_disposition": "attachment"},
        {"content_type": "text/html", "content_disposition": 'Attachment; filename="a.html"'},
        {"content_type": "text/html", "content_disposition": 'filename="a.html"'},
        {"content_disposition": "attachment"},
    ],
)
async def test_a_tag_in_a_text_or_a_file_proves_nothing(tmp_path, headers) -> None:
    transport = served({"/": page_with(**headers)})

    error = await refused(setup_store(tmp_path), transport)

    assert error.attempts[1][1] is Outcome.NOT_A_PAGE
    assert error.reason is RefusalReason.NOT_PROVEN and len(transport.requests) == 2
    assert "response not shown as an HTML page: refused" in str(error)
    assert str(error).endswith(f". Publish the file {FILE_PATH} instead of the tag")
    assert contains(str(error)) is False


@pytest.mark.asyncio
async def test_a_page_in_error_is_not_judged_on_its_type(tmp_path) -> None:
    failed = httpx.Response(500, headers={"content-type": "application/json"}, content=b"{}")

    error = await refused(setup_store(tmp_path), served({"/": failed}))

    assert error.attempts[1][1] is Outcome.ERROR and "instead of the tag" not in str(error)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["text/plain", "application/octet-stream", "text/html"])
async def test_the_file_is_accepted_whatever_its_type(tmp_path, kind: str) -> None:
    headers = {"Content-Type": kind, "Content-Disposition": "attachment"}
    file = httpx.Response(200, headers=headers, content=TOKEN.encode())

    proof = await verify(setup_store(tmp_path), served({FILE_PATH: file}))

    assert proof.method is OwnershipMethod.WELL_KNOWN


@pytest.mark.asyncio
async def test_a_wrong_token_does_not_lead_to_the_file(tmp_path) -> None:
    error = await refused(setup_store(tmp_path), served({"/": page(meta("another"))}))

    assert error.attempts[1][1] is Outcome.MISMATCH and "instead of the tag" not in str(error)


# --- Réponses anormales ---


@pytest.mark.asyncio
async def test_oversized_file_and_page_are_refused(tmp_path) -> None:
    big_file = TOKEN + " " * 2000
    big_page = page(meta()) + " " * PAGE_LIMIT_BYTES
    transport = served({FILE_PATH: big_file, "/": big_page})

    error = await refused(setup_store(tmp_path), transport)

    assert [outcome for _, outcome in error.attempts] == [Outcome.TOO_LARGE, Outcome.TOO_LARGE]


def encoded(encoding: str, data: bytes) -> httpx.Response:
    async def body() -> AsyncIterator[bytes]:
        yield data

    return httpx.Response(200, headers={"Content-Encoding": encoding}, content=body())


def compressed_twice(content: str) -> httpx.Response:
    return encoded("gzip, gzip", gzip.compress(gzip.compress(content.encode())))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("encoding", "encode", "outcome", "text"),
    [
        ("br", bytes, Outcome.UNREAD_COMPRESSION, "a way that Patchwork does not read"),
        # The text is whole, only the checksum is missing.
        ("gzip", lambda data: gzip.compress(data)[:-8], Outcome.UNFINISHED, "cut before the end"),
    ],
    ids=["br", "cut"],
)
async def test_a_proof_that_cannot_be_read_whole_is_refused_with_its_reason(
    tmp_path, encoding, encode, outcome, text
) -> None:
    answers = {
        FILE_PATH: encoded(encoding, encode(TOKEN.encode())),
        "/": encoded(encoding, encode(page(meta()).encode())),
    }

    error = await refused(setup_store(tmp_path), served(answers))

    assert [found for _, found in error.attempts] == [outcome] * 2
    assert error.reason is RefusalReason.UNAVAILABLE and error.infrastructure
    assert str(error).count(text) == 2 and not contains(error)


@pytest.mark.asyncio
async def test_a_proof_that_is_compressed_twice_is_refused_with_its_reason(tmp_path) -> None:
    answers = {FILE_PATH: compressed_twice(TOKEN), "/": compressed_twice(page(meta()))}

    error = await refused(setup_store(tmp_path), served(answers))

    assert [outcome for _, outcome in error.attempts] == [Outcome.NESTED_COMPRESSION] * 2
    assert error.reason is RefusalReason.UNAVAILABLE and error.infrastructure
    assert str(error).count("response compressed more than once: not read") == 2


@pytest.mark.asyncio
async def test_a_missing_file_and_a_page_compressed_twice_prove_nothing(tmp_path) -> None:
    error = await refused(setup_store(tmp_path), served({"/": compressed_twice(page(meta()))}))

    assert [outcome for _, outcome in error.attempts] == [
        Outcome.ABSENT,
        Outcome.NESTED_COMPRESSION,
    ]
    assert error.reason is RefusalReason.NOT_PROVEN


@pytest.mark.asyncio
async def test_a_declared_size_above_the_limit_is_refused_without_reading(tmp_path) -> None:
    oversized = httpx.Response(200, headers={"Content-Length": "2048"}, content=b"x" * 2048)

    error = await refused(setup_store(tmp_path), served({FILE_PATH: oversized, "/": ""}))

    assert error.attempts[0][1] is Outcome.TOO_LARGE


@pytest.mark.asyncio
async def test_a_file_exactly_at_the_limit_is_read(tmp_path) -> None:
    content = TOKEN + " " * (1024 - len(TOKEN))

    proof = await verify(setup_store(tmp_path), served({FILE_PATH: content}))

    assert proof.method is OwnershipMethod.WELL_KNOWN


@pytest.mark.asyncio
async def test_truncated_and_failing_responses_are_refused_as_errors(tmp_path) -> None:
    def broken(request: httpx.Request) -> httpx.Response:
        raise httpx.RemoteProtocolError("réponse tronquée")

    transport = RecordingTransport(broken)

    error = await refused(setup_store(tmp_path), transport)

    assert error.reason is RefusalReason.UNAVAILABLE and error.infrastructure
    assert [outcome for _, outcome in error.attempts] == [Outcome.ERROR, Outcome.ERROR]
    assert len(transport.requests) == 2  # aucune nouvelle tentative


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [429, 503, 500, 502, 418, 204])
async def test_throttling_and_unexpected_statuses_are_errors_without_retry(
    tmp_path, status
) -> None:
    transport = served({FILE_PATH: httpx.Response(status), "/": httpx.Response(status)})

    error = await refused(setup_store(tmp_path), transport)

    assert error.reason is RefusalReason.UNAVAILABLE
    assert len(transport.requests) == 2


@pytest.mark.asyncio
async def test_connection_failures_are_errors_without_retry(tmp_path) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connexion refusée")

    transport = RecordingTransport(refuse)

    error = await refused(setup_store(tmp_path), transport)

    assert error.reason is RefusalReason.UNAVAILABLE
    assert len(transport.requests) == 2


@pytest.mark.asyncio
async def test_a_mix_of_absent_and_failing_is_not_proven_rather_than_unavailable(tmp_path) -> None:
    transport = served({FILE_PATH: httpx.Response(404), "/": httpx.Response(500)})

    error = await refused(setup_store(tmp_path), transport)

    assert error.reason is RefusalReason.NOT_PROVEN


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403, 404, 410])
async def test_absent_statuses_mean_nothing_is_published(tmp_path, status) -> None:
    transport = served({FILE_PATH: httpx.Response(status), "/": httpx.Response(status)})

    error = await refused(setup_store(tmp_path), transport)

    assert [outcome for _, outcome in error.attempts] == [Outcome.ABSENT, Outcome.ABSENT]


# --- Redirections ---


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
async def test_a_cross_origin_redirect_is_refused_and_its_destination_never_contacted(
    tmp_path, status
) -> None:
    resolver = FakeResolver((PUBLIC,))
    redirect = httpx.Response(status, headers={"Location": "https://evil.example/patchwork"})
    transport = served({FILE_PATH: redirect, "/": redirect})

    with pytest.raises(VerificationRefused) as error:
        await verify_ownership(
            setup_store(tmp_path), Origin.parse(HOME), resolver=resolver, transport=transport
        )

    assert [outcome for _, outcome in error.value.attempts] == [Outcome.REDIRECT_CROSS_ORIGIN] * 2
    assert {request.headers["host"] for request in transport.requests} == {"example.com"}
    assert resolver.calls == [("example.com", 443)]  # evil.example n'est jamais résolu


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "location",
    [
        "http://example.com/.well-known/patchwork-verify.txt",  # autre schéma
        "https://example.com:8443/x",  # autre port
        "https://www.example.com/x",  # autre hôte
        "//evil.example/x",
        "https://example.com@evil.example/x",
    ],
)
async def test_redirects_to_variants_of_the_origin_are_cross_origin(tmp_path, location) -> None:
    redirect = httpx.Response(302, headers={"Location": location})

    error = await refused(setup_store(tmp_path), served({FILE_PATH: redirect, "/": redirect}))

    assert error.attempts[0][1] is Outcome.REDIRECT_CROSS_ORIGIN


LAB = Origin.parse("http://lab.example:8080")


@pytest.mark.parametrize(
    "location",
    [
        "/login.php",
        "login",
        "/x?a=b/../c#d",
        "/fr/",
        "/a;b",
        "/.well-known/",
        "/...",
        "/%2e%2e%2fx",
        "http://lab.example:8080/x",
        "HTTP://LAB.example:8080/x",
        "//lab.example:8080/x",
    ],
)
def test_a_redirect_of_the_home_page_leads_to_another_page(location: str) -> None:
    assert home_leads_to_another_page(LAB, location)


@pytest.mark.parametrize(
    "location",
    [
        None,
        "",
        "/",
        "?a=b",
        "#a",
        "//",
        "///",
        ".",
        "./",
        "/./",
        "/../",
        "/a/..",
        "/%2e/",
        "/a/%2E%2e",
        "/%2f",
        "/;a=b",
        "\\",
        "/\\",
        "http://lab.example:8080",
        "http://lab.example:8080//?a#b",
        "http://lab.example/x",
        "https://lab.example:8080/x",
        "http://www.lab.example:8080/x",
        "//other.example/x",
        "http://[x]/",
        "http://lab.example:99999/x",
        "javascript:x",
    ],
)
def test_a_redirect_to_the_home_page_or_to_another_origin_does_not(location: str | None) -> None:
    assert not home_leads_to_another_page(LAB, location)


@pytest.mark.asyncio
async def test_a_same_origin_redirect_is_not_followed_either(tmp_path) -> None:
    redirect = httpx.Response(302, headers={"Location": "/nouvel-emplacement.txt"})
    transport = served({FILE_PATH: redirect, "/": redirect, "/nouvel-emplacement.txt": TOKEN})

    error = await refused(setup_store(tmp_path), transport)

    assert [outcome for _, outcome in error.attempts] == [Outcome.REDIRECT, Outcome.REDIRECT]
    assert [request.url.path for request in transport.requests] == [FILE_PATH, "/"]


@pytest.mark.asyncio
@pytest.mark.parametrize("location", [None, "http://[invalide", "http://a:b:c/"])
async def test_a_redirect_without_or_with_an_invalid_location_never_proves_anything(
    tmp_path, location
) -> None:
    headers = {} if location is None else {"Location": location}
    redirect = httpx.Response(302, headers=headers)

    error = await refused(setup_store(tmp_path), served({FILE_PATH: redirect, "/": redirect}))

    assert error.attempts[0][1] in {
        Outcome.REDIRECT,
        Outcome.REDIRECT_CROSS_ORIGIN,
        Outcome.ERROR,
    }
    assert error.reason in {RefusalReason.NOT_PROVEN, RefusalReason.UNAVAILABLE}


# --- Défi, expiration, origine ---


@pytest.mark.asyncio
async def test_no_challenge_means_no_request_at_all(tmp_path) -> None:
    store = ChallengeStore(tmp_path / "vide.json", clock=Clock())
    transport = served({FILE_PATH: TOKEN})

    error = await refused(store, transport)

    assert error.reason is RefusalReason.NO_CHALLENGE and not error.infrastructure
    assert transport.requests == []


@pytest.mark.asyncio
async def test_an_expired_challenge_is_refused_without_any_request(tmp_path) -> None:
    clock = Clock()
    store = setup_store(tmp_path, clock=clock)
    clock.moment = T0 + timedelta(hours=24)
    transport = served({FILE_PATH: TOKEN})

    error = await refused(store, transport, clock=clock)

    assert error.reason is RefusalReason.NO_CHALLENGE
    assert transport.requests == []


@pytest.mark.asyncio
async def test_a_challenge_expiring_during_the_verification_is_refused(tmp_path) -> None:
    clock = Clock()
    store = setup_store(tmp_path, clock=clock)

    def slow(request: httpx.Request) -> httpx.Response:
        clock.moment = T0 + timedelta(hours=24, seconds=1)  # l'horloge saute pendant la requête
        return httpx.Response(200, content=TOKEN.encode())

    error = await refused(store, RecordingTransport(slow), clock=clock)

    assert error.reason is RefusalReason.EXPIRED


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "origin",
    [
        "https://example.com:8443",
        "http://example.com",
        "https://www.example.com",
        "https://example.org",
        "https://sub.example.com",
        "https://example.com.evil.example",
    ],
)
async def test_a_challenge_never_applies_to_another_origin(tmp_path, origin) -> None:
    store = setup_store(tmp_path, HOME)
    transport = served({FILE_PATH: TOKEN, "/": page(meta())})

    error = await refused(store, transport, origin=origin)

    assert error.reason in {RefusalReason.NO_CHALLENGE, RefusalReason.INSECURE_SCHEME}
    assert transport.requests == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "spelling", ["https://EXAMPLE.com", "https://example.com:443/", "HTTPS://Example.Com."]
)
async def test_equivalent_spellings_of_the_origin_share_the_challenge(tmp_path, spelling) -> None:
    proof = await verify(setup_store(tmp_path), served({FILE_PATH: TOKEN}), origin=spelling)

    assert proof.origin == Origin.parse(HOME)


# --- Schéma, adresses, exemption loopback ---


@pytest.mark.asyncio
async def test_http_is_refused_for_a_public_host_before_any_request(tmp_path) -> None:
    store = setup_store(tmp_path, "http://example.com")
    transport = served({FILE_PATH: TOKEN})

    error = await refused(store, transport, origin="http://example.com")

    assert error.reason is RefusalReason.INSECURE_SCHEME
    assert transport.requests == []


@pytest.mark.asyncio
async def test_a_mixed_public_and_private_resolution_counts_as_public(tmp_path) -> None:
    store = setup_store(tmp_path, "http://example.com")

    error = await refused(
        store,
        served({FILE_PATH: TOKEN}),
        origin="http://example.com",
        addresses=("10.0.0.5", PUBLIC),
        allow_private=True,
    )

    assert error.reason is RefusalReason.INSECURE_SCHEME


@pytest.mark.asyncio
@pytest.mark.parametrize("address", ["10.0.0.5", "192.168.1.20", "172.16.0.9", "fd00::1"])
async def test_private_targets_need_allow_private_and_never_widen_automatically(
    tmp_path, address
) -> None:
    store = setup_store(tmp_path, "https://lab.example")
    transport = served({FILE_PATH: TOKEN})

    with pytest.raises(NonPublicAddressError):
        await verify(store, transport, origin="https://lab.example", addresses=(address,))

    assert transport.requests == []


@pytest.mark.asyncio
@pytest.mark.parametrize("scheme", ["http", "https"])
async def test_private_non_loopback_targets_are_not_exempt_and_may_use_http(
    tmp_path, scheme
) -> None:
    origin = f"{scheme}://lab.example"
    store = setup_store(tmp_path, origin)
    transport = served({FILE_PATH: TOKEN})

    proof = await verify(
        store, transport, origin=origin, addresses=("10.0.0.5",), allow_private=True
    )

    assert proof.method is OwnershipMethod.WELL_KNOWN and proof.status == "verified"
    assert proof.pinned_addresses == ("10.0.0.5",)
    assert len(transport.requests) == 1


@pytest.mark.asyncio
async def test_a_private_non_loopback_target_without_a_challenge_is_refused(tmp_path) -> None:
    store = ChallengeStore(tmp_path / "vide.json", clock=Clock())

    error = await refused(
        store,
        served({}),
        origin="http://10.0.0.5",
        addresses=("10.0.0.5",),
        allow_private=True,
    )

    assert error.reason is RefusalReason.NO_CHALLENGE


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "addresses", [("127.0.0.1",), ("127.0.0.2",), ("::1",), ("127.0.0.1", "::1")]
)
async def test_loopback_is_exempt_without_challenge_or_request(tmp_path, addresses) -> None:
    store = ChallengeStore(tmp_path / "vide.json", clock=Clock())
    transport = served({FILE_PATH: TOKEN})

    proof = await verify(
        store,
        transport,
        origin="http://localhost:8080",
        addresses=addresses,
        allow_private=True,
    )

    assert proof.method is OwnershipMethod.LOOPBACK and proof.status == "loopback_exempt"
    assert proof.fingerprint is None
    assert proof.pinned_addresses == tuple(sorted(addresses))
    assert proof.expires_at == T0 + timedelta(hours=24)
    assert transport.requests == []


@pytest.mark.asyncio
async def test_loopback_still_needs_allow_private(tmp_path) -> None:
    store = ChallengeStore(tmp_path / "vide.json", clock=Clock())

    with pytest.raises(NonPublicAddressError):
        await verify(store, served({}), origin="http://localhost", addresses=("127.0.0.1",))


@pytest.mark.asyncio
async def test_loopback_mixed_with_a_private_address_is_not_exempt(tmp_path) -> None:
    store = ChallengeStore(tmp_path / "vide.json", clock=Clock())

    error = await refused(
        store,
        served({}),
        origin="http://localhost",
        addresses=("127.0.0.1", "10.0.0.5"),
        allow_private=True,
    )

    assert error.reason is RefusalReason.NO_CHALLENGE


@pytest.mark.asyncio
async def test_loopback_exemption_can_be_disabled_to_exercise_the_real_path(tmp_path) -> None:
    origin = "http://localhost:8080"
    store = setup_store(tmp_path, origin)
    transport = served({FILE_PATH: TOKEN})

    proof = await verify(
        store,
        transport,
        origin=origin,
        addresses=("127.0.0.1",),
        allow_private=True,
        exempt_loopback=False,
    )

    assert proof.method is OwnershipMethod.WELL_KNOWN and len(transport.requests) == 1


@pytest.mark.asyncio
async def test_invalid_or_unresolvable_hosts_raise_safety_errors_without_request(tmp_path) -> None:
    class Failing(FakeResolver):
        async def resolve(self, host: str, port: int) -> tuple[str, ...]:
            raise InvalidTargetError("Cannot resolve the host 'example.com'.")

    transport = served({})

    with pytest.raises(InvalidTargetError):
        await verify_ownership(
            setup_store(tmp_path), Origin.parse(HOME), resolver=Failing(()), transport=transport
        )

    assert transport.requests == []


# --- Adresses épinglées ---


@pytest.mark.asyncio
async def test_the_host_is_resolved_once_and_requests_use_the_pinned_address(tmp_path) -> None:
    resolver = FakeResolver((PUBLIC, "93.184.216.35"), ("10.0.0.5",))  # le 2e DNS serait piégé
    transport = served({"/": page(meta())})
    store = setup_store(tmp_path)

    proof = await verify_ownership(
        store, Origin.parse(HOME), resolver=resolver, transport=transport, clock=Clock()
    )

    assert resolver.calls == [("example.com", 443)]
    assert proof.pinned_addresses == (PUBLIC, "93.184.216.35")
    assert {request.url.host for request in transport.requests} == {PUBLIC}
    assert {request.headers["host"] for request in transport.requests} == {"example.com"}
    assert len(transport.requests) == 2


@pytest.mark.asyncio
async def test_the_pinned_addresses_are_sorted_and_deduplicated(tmp_path) -> None:
    proof = await verify(
        setup_store(tmp_path),
        served({FILE_PATH: TOKEN}),
        addresses=("93.184.216.35", PUBLIC, PUBLIC),
    )

    assert proof.pinned_addresses == (PUBLIC, "93.184.216.35")


# --- Aucune fuite du jeton ---


@pytest.mark.asyncio
async def test_the_token_never_appears_in_errors_proofs_logs_or_state(tmp_path, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    store = setup_store(tmp_path)
    artefacts: list[object] = []
    bad = served({FILE_PATH: TOKEN + "x", "/": page(meta(TOKEN + "x"))})

    artefacts.append(await refused(store, bad))
    artefacts.append(await verify(setup_store(tmp_path / "ok"), served({FILE_PATH: TOKEN})))
    artefacts.append(await refused(store, served({FILE_PATH: httpx.Response(500)})))

    for artefact in artefacts:
        assert contains(artefact) is False
        assert contains(repr(artefact)) is False
    assert contains(caplog.text) is False
    assert contains(store.path.read_bytes().decode()) is False
    assert contains(artefacts[0].args) is False


def test_error_messages_do_not_expose_what_the_target_returned() -> None:
    error = VerificationRefused(RefusalReason.NOT_PROVEN, ((".well-known file", Outcome.MISMATCH),))

    assert "does not match the challenge" in str(error)
    assert ".well-known file" in str(error)
    assert str(VerificationRefused(RefusalReason.NO_CHALLENGE)).startswith("Verification refused")


# --- Aucune preuve sans vérification ---


@pytest.mark.asyncio
async def test_a_failed_verification_never_returns_a_proof(tmp_path) -> None:
    results = []
    for table in ({}, {FILE_PATH: "faux"}, {"/": page(body=meta())}):
        with pytest.raises(VerificationRefused):
            results.append(await verify(setup_store(tmp_path / str(len(results))), served(table)))

    assert results == []


def test_a_proof_cannot_be_built_by_hand() -> None:
    with pytest.raises(PermissionError):
        OwnershipProof(
            origin=Origin.parse(HOME),
            method=OwnershipMethod.WELL_KNOWN,
            verified_at=T0,
            expires_at=T0 + timedelta(hours=24),
            fingerprint="0123456789ab",
            pinned_addresses=(PUBLIC,),
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "address",
    [
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "0.0.0.0",
        "255.255.255.255",
        "240.0.0.1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",  # Teredo (RFC 4380)
    ],
)
async def test_allow_private_never_unlocks_always_blocked_ranges_for_verify(
    tmp_path, address
) -> None:
    store = setup_store(tmp_path, "https://lab.example")
    transport = served({FILE_PATH: TOKEN})

    with pytest.raises(NonPublicAddressError, match="--allow-private does not"):
        await verify(
            store,
            transport,
            origin="https://lab.example",
            addresses=(address,),
            allow_private=True,
        )

    assert transport.requests == []


# --- A character reference with thousands of digits ---

LONG_REFERENCE = "&#" + "9" * 5000 + ";"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "text",
    ["<title>{}</title>", '<meta name="description" content="{}">'],
    ids=["title", "attribute"],
)
async def test_a_long_character_reference_does_not_hide_the_tag(tmp_path, text: str) -> None:
    transport = served({"/": page(text.format(LONG_REFERENCE) + meta())})

    proof = await verify(setup_store(tmp_path), transport)

    assert proof.method is OwnershipMethod.META


@pytest.mark.asyncio
async def test_a_long_character_reference_is_not_a_token(tmp_path) -> None:
    transport = served({"/": page(meta(LONG_REFERENCE))})

    error = await refused(setup_store(tmp_path), transport)

    assert error.reason is RefusalReason.NOT_PROVEN
    assert error.attempts[-1] == ("meta tag", Outcome.MISMATCH)
