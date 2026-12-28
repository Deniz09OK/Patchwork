"""Interprétation locale des réponses de sondes : exposé, non exposé, non concluant ou erreur.

Ce module ne fait aucune requête : il n'importe ni client, ni transport, ni ``socket``, et ne reçoit
que des ``ProbeResponse`` déjà obtenues. Une exposition n'est déclarée que si une signature
**structurelle** est directement observée (balises attendues aux endroits attendus), jamais sur un
simple code 200 ni sur la présence d'un mot dans le texte visible.

Un ``ProbeResult`` ne contient aucun extrait du corps : seulement l'identifiant de la sonde, son
chemin fixe, le statut HTTP, le nom d'une signature d'un ensemble fermé, un code de raison et
l'indicateur de troncature. Les valeurs trouvées (nom de branche, hôte, fichiers listés) sont
ignorées après la comparaison.
"""

import codecs
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import StrEnum

from patchwork.markup import TolerantHTMLParser
from patchwork.models import Confidence
from patchwork.safety.catalog import PROBE_PATHS, ProbeId, ProbeResponse


class Outcome(StrEnum):
    EXPOSED = "exposed"
    NOT_EXPOSED = "not_exposed"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"


class Reason(StrEnum):
    """Pourquoi ce résultat. Codes fermés : jamais de texte issu de la cible."""

    SIGNATURE_OBSERVED = "signature_observed"
    ACCESS_REFUSED = "access_refused"  # 401 / 403
    NOT_FOUND = "not_found"  # 404 / 410
    SIGNATURE_ABSENT = "signature_absent"  # none, and none possible after a cut
    NOT_HTML = "not_html"
    REDIRECT_NOT_FOLLOWED = "redirect_not_followed"
    UNEXPECTED_STATUS = "unexpected_status"
    SERVER_ERROR = "server_error"  # 5xx
    TRUNCATED = "truncated"  # corps coupé avant une conclusion fiable
    BINARY_CONTENT = "binary_content"
    UNDECODABLE = "undecodable"
    UNSUPPORTED_CHARSET = "unsupported_charset"
    UNEXPECTED_LAYOUT = "unexpected_layout"
    PROBE_FAILED = "probe_failed"  # la sonde n'a pas pu être envoyée ou terminée
    BUDGET_EXHAUSTED = "budget_exhausted"  # budget global de requêtes épuisé
    PROBES_HALTED = "probes_halted"  # les sondes ont été arrêtées avant celle-ci
    NOT_RUN = "not_run"  # aucune réponse ni tentative enregistrée pour cette sonde


class Signature(StrEnum):
    """Noms des seules signatures reconnues."""

    GIT_HEAD_REF = "git-head-ref"
    GIT_HEAD_DETACHED = "git-head-detached"
    APACHE_SERVER_STATUS = "apache-server-status"
    LISTING_NGINX = "directory-listing-nginx"
    LISTING_APACHE = "directory-listing-apache"
    LISTING_PYTHON = "directory-listing-python"
    LISTING_IIS = "directory-listing-iis"


@dataclass(frozen=True, slots=True)
class ProbeResult:
    """Résultat minimal : aucune valeur ni extrait du corps."""

    probe_id: ProbeId
    path: str
    status_code: int | None
    outcome: Outcome
    #: Confirmé seulement si la signature est directement observée ; ``None`` sans conclusion.
    confidence: Confidence | None
    signature: Signature | None
    reason: Reason
    truncated: bool = False


#: Raisons d'une sonde sans réponse : jamais interprétées comme « non exposé ».
FAILURE_REASONS = frozenset(
    {Reason.PROBE_FAILED, Reason.BUDGET_EXHAUSTED, Reason.PROBES_HALTED, Reason.NOT_RUN}
)


def failed(probe_id: ProbeId, reason: Reason = Reason.PROBE_FAILED) -> ProbeResult:
    """Résultat d'une sonde qui n'a pas abouti (budget, limitation de débit, erreur réseau...)."""
    if reason not in FAILURE_REASONS:
        raise ValueError("Unknown failure reason for a probe without a response.")
    return ProbeResult(probe_id, PROBE_PATHS[probe_id], None, Outcome.ERROR, None, None, reason)


def interpret(response: ProbeResponse) -> ProbeResult:
    """Interprète une réponse déjà obtenue. Pure, déterministe, ne lève pas d'exception."""
    status = response.status_code
    if status in {401, 403}:
        return _result(response, Outcome.NOT_EXPOSED, Reason.ACCESS_REFUSED, Confidence.PROBABLE)
    if status in {404, 410}:
        return _result(response, Outcome.NOT_EXPOSED, Reason.NOT_FOUND, Confidence.PROBABLE)
    if 300 <= status < 400:
        return _result(response, Outcome.INCONCLUSIVE, Reason.REDIRECT_NOT_FOLLOWED)
    if 500 <= status < 600:
        return _result(response, Outcome.ERROR, Reason.SERVER_ERROR)
    if status != 200:
        return _result(response, Outcome.INCONCLUSIVE, Reason.UNEXPECTED_STATUS)
    if response.probe_id is ProbeId.GIT_HEAD:
        return _interpret_git_head(response)
    return _interpret_html(response)


def _result(
    response: ProbeResponse,
    outcome: Outcome,
    reason: Reason,
    confidence: Confidence | None = None,
    signature: Signature | None = None,
) -> ProbeResult:
    return ProbeResult(
        response.probe_id,
        PROBE_PATHS[response.probe_id],
        response.status_code,
        outcome,
        confidence,
        signature,
        reason,
        response.truncated,
    )


# --- .git/HEAD ---------------------------------------------------------------------------------

# Première ligne d'un HEAD : une référence, ou (HEAD détaché) un identifiant d'objet complet.
# Composants de référence valides : ni vides, ni commençant par un point (donc ni « . » ni « .. »).
_GIT_REF = re.compile(rb"ref: refs(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*){2,}")
_GIT_OBJECT = re.compile(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_MAX_LINE = 300


def _interpret_git_head(response: ProbeResponse) -> ProbeResult:
    body = response.content
    first, newline, rest = body.partition(b"\n")
    if not newline and (response.truncated or len(first) > _MAX_LINE):
        return _result(response, Outcome.INCONCLUSIVE, Reason.TRUNCATED)
    first = first.removesuffix(b"\r")
    signature = (
        Signature.GIT_HEAD_REF
        if _GIT_REF.fullmatch(first)
        else Signature.GIT_HEAD_DETACHED
        if _GIT_OBJECT.fullmatch(first)
        else None
    )
    if signature is None:
        # La première ligne est entièrement visible et n'a pas la forme d'un HEAD.
        return _result(response, Outcome.NOT_EXPOSED, Reason.SIGNATURE_ABSENT, Confidence.POSSIBLE)
    if rest.strip():  # un vrai HEAD tient sur une ligne : le reste d'une page n'en est pas un
        return _result(response, Outcome.INCONCLUSIVE, Reason.UNEXPECTED_LAYOUT)
    return _result(
        response, Outcome.EXPOSED, Reason.SIGNATURE_OBSERVED, Confidence.CONFIRMED, signature
    )


# --- Pages HTML : server-status et listing de / -------------------------------------------------

_TEXT_CHARSETS = {
    "utf-8": "utf-8-sig",
    "utf8": "utf-8-sig",
    "us-ascii": "ascii",
    "ascii": "ascii",
    "iso-8859-1": "latin-1",
    "latin1": "latin-1",
    "latin-1": "latin-1",
    "windows-1252": "cp1252",
    "cp1252": "cp1252",
    "iso-8859-15": "iso8859-15",
}
_HTML_TYPES = {"text/html", "application/xhtml+xml"}
_CONTENT_TYPE = re.compile(r"\s*([^;\s]+)\s*(?:;(.*))?$", re.DOTALL)
_CHARSET = re.compile(r"""charset\s*=\s*["']?([A-Za-z0-9_.:-]+)""", re.IGNORECASE)


def _interpret_html(response: ProbeResponse) -> ProbeResult:
    media, charset = _media_type(response.headers.get("content-type"))
    if media is not None and media not in _HTML_TYPES:
        return _result(response, Outcome.NOT_EXPOSED, Reason.NOT_HTML, Confidence.POSSIBLE)
    body = response.content
    if b"\x00" in body:
        return _result(response, Outcome.INCONCLUSIVE, Reason.BINARY_CONTENT)
    codec = _TEXT_CHARSETS.get(charset, None) if charset else "utf-8-sig"
    if codec is None:
        return _result(response, Outcome.INCONCLUSIVE, Reason.UNSUPPORTED_CHARSET)
    try:
        # Un caractère coupé en fin de corps tronqué n'est pas une erreur.
        text = codecs.getincrementaldecoder(codec)("strict").decode(
            body, final=not response.truncated
        )
    except UnicodeDecodeError:
        return _result(response, Outcome.INCONCLUSIVE, Reason.UNDECODABLE)

    page = _Page.parse(text)
    candidates = _candidates(response.probe_id, page)
    signature = (
        _server_status(page, candidates)
        if response.probe_id is ProbeId.SERVER_STATUS
        else _listing(page, candidates, codec, truncated=response.truncated)
    )
    if signature is not None:
        return _result(
            response, Outcome.EXPOSED, Reason.SIGNATURE_OBSERVED, Confidence.CONFIRMED, signature
        )
    if response.truncated and (candidates or not _title_is_settled(text)):
        return _result(response, Outcome.INCONCLUSIVE, Reason.TRUNCATED)
    return _result(response, Outcome.NOT_EXPOSED, Reason.SIGNATURE_ABSENT, Confidence.POSSIBLE)


def _media_type(value: str | None) -> tuple[str | None, str | None]:
    if value is None:
        return None, None
    match = _CONTENT_TYPE.match(value)
    if match is None:
        return "", None
    charset = _CHARSET.search(match.group(2) or "")
    return match.group(1).lower(), charset.group(1).lower() if charset else None


@dataclass(slots=True)
class _Anchor:
    href: str
    in_pre: bool
    text: list[str] = field(default_factory=list)
    #: False if the page stops before the end of the link.
    whole: bool = False


@dataclass(slots=True)
class _Columns:
    """A ``<pre>`` or a ``<table>``: its text before its first link or line, then whether it has
    icons and links. In a table, this text is the titles of the first row.
    """

    heading: list[str] = field(default_factory=list)
    heading_done: bool = False
    has_icon: bool = False
    has_link: bool = False


class _Page(TolerantHTMLParser):
    """Relève la structure utile : titre, h1, ancres, listes ul, blocs pre et tableaux."""

    # Contenus où une balise n'est jamais un élément réel du document.
    _INERT = frozenset(
        {
            "script", "style", "noscript", "template", "svg", "math", "textarea",
            "iframe", "noembed", "xmp", "select", "object", "frameset", "plaintext",
        }
    )  # fmt: skip

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title: list[str] = []
        self.h1: list[str] = []
        self.anchors: list[_Anchor] = []
        self.pre_text: list[str] = []
        self.pres: list[_Columns] = []
        self.tables: list[_Columns] = []
        #: Those that are not closed yet, one inside another.
        self._open_tables: list[_Columns] = []
        #: The links of each list. Those of a list inside another one belong to the first one.
        self.lists: list[list[_Anchor]] = []
        self._ul = 0
        self._anchor: _Anchor | None = None
        self._inert = 0
        self._in_title = False
        self._title_done = False
        self._in_h1 = False
        self._h1_buffer: list[str] = []
        self._pre = 0
        self._body_seen = False

    @classmethod
    def parse(cls, text: str) -> "_Page":
        page = cls()
        page.feed(text)
        page.close()
        return page

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._inert:
            if tag in self._INERT:
                self._inert += 1
            return
        if tag in self._INERT:
            self._inert += 1
        elif tag == "title" and not self._title_done and not self._body_seen:
            self._in_title = True
        elif tag == "body":
            self._body_seen = True
        elif tag == "h1":
            self._in_h1 = True
            self._h1_buffer = []
        elif tag == "pre":
            if self._pre == 0:
                self.pres.append(_Columns())
            self._pre += 1
        elif tag == "table":
            self.tables.append(_Columns())
            self._open_tables.append(self.tables[-1])
        elif tag == "th" and self._open_tables:
            self._open_tables[-1].heading.append(" ")  # two titles are not one word
        elif tag == "td" and self._open_tables:
            self._open_tables[-1].heading_done = True  # an ordinary cell is not a title
        elif tag == "ul":
            if self._ul == 0:
                self.lists.append([])
            self._ul += 1
        elif tag == "a":
            self._end_anchor()
            href = next((value for key, value in attrs if key == "href"), None)
            if href is not None:
                self._start_anchor(href)
        elif tag == "hr":
            for block in self._open_blocks():
                block.heading_done = True
        elif tag == "img":
            for block in self._open_blocks():
                block.has_icon = True

    def handle_endtag(self, tag: str) -> None:
        if tag in self._INERT:
            self._inert = max(0, self._inert - 1)
            return
        if self._inert:
            return
        if tag == "title" and self._in_title:
            self._in_title = False
            self._title_done = True
        elif tag == "h1" and self._in_h1:
            self._in_h1 = False
            self.h1.append(_clean("".join(self._h1_buffer)))
        elif tag == "pre":
            self._pre = max(0, self._pre - 1)
        elif tag == "tr" and self._open_tables:
            self._open_tables[-1].heading_done = True
        elif tag == "table" and self._open_tables:
            self._open_tables.pop()
        elif tag == "ul":
            self._ul = max(0, self._ul - 1)
        elif tag == "a":
            self._end_anchor()

    def _open_blocks(self) -> Iterator[_Columns]:
        """The ``<pre>`` and the table that hold what is read now."""
        if self._pre:
            yield self.pres[-1]
        if self._open_tables:
            yield self._open_tables[-1]

    def _start_anchor(self, href: str) -> None:
        self._anchor = _Anchor(href, self._pre > 0)
        self.anchors.append(self._anchor)
        if self._ul:
            self.lists[-1].append(self._anchor)
        for block in self._open_blocks():
            block.heading_done = block.has_link = True

    def _end_anchor(self) -> None:
        """At ``</a>``, or at the next ``<a>``: a link is never inside another one."""
        if self._anchor is not None:
            self._anchor.whole = True
            self._anchor = None

    def handle_data(self, data: str) -> None:
        if self._inert:
            return
        if self._in_title:
            self.title.append(data)
        if self._in_h1:
            self._h1_buffer.append(data)
        if self._anchor is not None:
            self._anchor.text.append(data)
        if self._pre:
            self.pre_text.append(data)
        for block in self._open_blocks():
            if not block.heading_done:
                block.heading.append(data)

    @property
    def has_ul(self) -> bool:
        return bool(self.lists)

    @property
    def title_text(self) -> str:
        return _clean("".join(self.title)) if self._title_done else ""

    @property
    def title_settled(self) -> bool:
        """The title is complete, or the body started without one: a later title is ignored."""
        return self._title_done or (self._body_seen and not self._in_title)


def _clean(value: str) -> str:
    return " ".join(value.split())


#: What may follow a cut page. If a quote of an attribute is still open, one of the first tails
#: closes it and opens another: that tag, and everything read after it, are then unfinished again.
#: "-->" does the same to a comment that was closed at once ("<!-->"): it extends to that tail.
_TAILS = ("", '" x="', "' x='", "-->")


def _title_is_settled(text: str) -> bool:
    """Whether the title of a cut page stays the same whatever follows the cut.

    ``close()`` is never called here: it ends the page, and this one is only cut. It drops an
    unfinished tag or comment, as a browser does at the real end of a page, while ``feed()`` waits
    for the end that may still follow. What ``feed()`` can still read differently later is a tag
    with an open quote and, in some versions of Python, a comment closed at once: "<!-->" is a
    whole comment only as long as no "-->" follows. Hence the tails.
    """
    for tail in _TAILS:
        page = _Page()
        page.feed(text + tail)
        if not page.title_settled:
            return False
    return True


# --- Signatures --------------------------------------------------------------------------------

_APACHE_STATUS_H1 = re.compile(r"Apache Server Status for \S+(?: \(via [0-9A-Fa-f:.]+\))?")
_APACHE_SORT_LINK = re.compile(r"\?C=[NMSD][;&]O=[AD]")
_ESCAPED = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
#: The columns of a listing without sort links, in the order that Apache always writes.
_APACHE_COLUMNS = "Name Last modified Size Description"
_IIS_ROW = re.compile(r"<dir>|\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}\s+[AP]M\s+\d", re.IGNORECASE)

#: Title required by each HTML signature: the only definition. The functions below only look at the
#: signatures that the title allows, so one that is missing here is never recognized at all.
_REQUIRED_TITLES: dict[ProbeId, dict[Signature, re.Pattern[str]]] = {
    ProbeId.SERVER_STATUS: {
        Signature.APACHE_SERVER_STATUS: re.compile(r"Apache Status"),
    },
    ProbeId.DIRECTORY_LISTING: {
        Signature.LISTING_NGINX: re.compile(r"Index of /"),
        Signature.LISTING_APACHE: re.compile(r"Index of /"),
        Signature.LISTING_PYTHON: re.compile(r"Directory listing for /"),
        Signature.LISTING_IIS: re.compile(r"\S+ - /"),
    },
}


def _candidates(probe_id: ProbeId, page: _Page) -> frozenset[Signature]:
    """Signatures of the probe that the title of the page allows."""
    titles = _REQUIRED_TITLES[probe_id]
    return frozenset(item for item in titles if titles[item].fullmatch(page.title_text))


def _server_status(page: _Page, candidates: frozenset[Signature]) -> Signature | None:
    """Page de mod_status : title « Apache Status » et h1 « Apache Server Status for ... »."""
    if Signature.APACHE_SERVER_STATUS not in candidates:
        return None
    if any(_APACHE_STATUS_H1.fullmatch(heading) for heading in page.h1):
        return Signature.APACHE_SERVER_STATUS
    return None


def _listing(
    page: _Page, candidates: frozenset[Signature], codec: str, *, truncated: bool
) -> Signature | None:
    if page.title_text not in page.h1:  # every listing repeats its title in a h1
        return None
    if Signature.LISTING_NGINX in candidates:
        if any(anchor.in_pre and anchor.href == "../" for anchor in page.anchors):
            return Signature.LISTING_NGINX
    if Signature.LISTING_APACHE in candidates:
        if any(_APACHE_SORT_LINK.fullmatch(anchor.href) for anchor in page.anchors):
            return Signature.LISTING_APACHE
        if any(_lists_files(links, codec, truncated=truncated) for links in page.lists):
            return Signature.LISTING_APACHE
        if any(_has_apache_columns(block) for block in (*page.pres, *page.tables)):
            return Signature.LISTING_APACHE
    if Signature.LISTING_PYTHON in candidates and page.has_ul:
        return Signature.LISTING_PYTHON
    if Signature.LISTING_IIS in candidates:
        rows = _clean(" ".join(page.pre_text))
        if any(anchor.in_pre for anchor in page.anchors) and _IIS_ROW.search(rows):
            return Signature.LISTING_IIS
    return None


def _lists_files(links: list[_Anchor], codec: str, *, truncated: bool) -> bool:
    """The list of Apache without ``IndexOptions``: each link shows the name of a file, which is
    also its address. The last link of a page that is cut can be unfinished: it does not count.
    """
    if truncated and links and not links[-1].whole:
        links = links[:-1]
    return bool(links) and all(_shows_its_address(link, codec) for link in links)


def _shows_its_address(link: _Anchor, codec: str) -> bool:
    """Apache writes the bytes of a name as they are, whatever the charset of the page. A name with
    a colon has an address that begins with "./".
    """
    address = link.href.removeprefix("./")
    name = address.removesuffix("/")
    if not name or not {"/", "?", "#"}.isdisjoint(name):
        return False
    return _clean(_decoded(address, codec)) == _clean("".join(link.text))


def _decoded(address: str, codec: str) -> str:
    """The name that an address gives: "%20" is a space. ``urllib`` has a function for it, but this
    module imports nothing that can make a request.
    """

    def characters(escaped: re.Match[str]) -> str:
        return bytes.fromhex(escaped[0].replace("%", "")).decode(codec, "replace")

    return _ESCAPED.sub(characters, address)


def _has_apache_columns(block: _Columns) -> bool:
    """The listing of Apache with ``IndexOptions SuppressColumnSorting``. It is a table with
    ``HTMLTable``, as in the packages of Debian, Ubuntu and Red Hat.
    """
    columns = _clean("".join(block.heading))
    return block.has_icon and block.has_link and columns == _APACHE_COLUMNS
