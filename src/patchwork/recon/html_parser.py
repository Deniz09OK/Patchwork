from collections.abc import Callable

from patchwork.markup import TolerantHTMLParser

#: Different links kept for one page: far more than a scan follows, with 100 pages at most.
MAX_LINKS_PER_PAGE = 5000

#: What the type of a script contains when it is run. A service can add a prefix, such as
#: "0a1b2c-text/javascript", to run the script itself.
_SCRIPT_LANGUAGES = ("javascript", "ecmascript", "jscript", "livescript")


def _no_limit() -> None:
    """For a page that is read outside a scan."""


def _is_run(script_type: str | None) -> bool:
    kind = (script_type or "").strip().lower()
    return kind in {"", "module"} or any(language in kind for language in _SCRIPT_LANGUAGES)


class ObservationHTMLParser(TolerantHTMLParser):
    """Keeps the elements of a page that the crawler and the detectors use.

    A browser loads nothing from a ``<textarea>``, which holds text, or from a ``<template>``: only
    their links are kept. ``check_time`` is called for each piece of the page. It raises
    ``TimeoutError`` to stop.
    """

    def __init__(self, check_time: Callable[[], None] = _no_limit) -> None:
        super().__init__(convert_charrefs=True)
        self._check_time = check_time
        self._links: dict[str, None] = {}
        self._in_textarea = False
        self._templates = 0  # those that are open: a template can hold another one
        self.generators: list[str] = []
        self.script_sources: list[str] = []
        self.link_hrefs: list[str] = []
        self.image_sources: list[str] = []
        self.html_attributes: list[str] = []
        #: More different links than ``MAX_LINKS_PER_PAGE``: the next ones are not kept.
        self.links_ignored = False
        #: False if the time ran out: the elements are those that precede.
        self.complete = True

    @property
    def links(self) -> list[str]:
        """Addresses of the links, each one once, without their fragment."""
        return list(self._links)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._check_time()
        attributes = {name.lower(): value for name, value in attrs}
        if tag.lower() == "a":
            self._keep_link(attributes.get("href") or "")
        elif self._in_textarea:
            return
        elif tag.lower() == "textarea":
            self._in_textarea = True
        elif tag.lower() == "template":
            self._templates += 1
        elif self._templates:
            return
        elif tag.lower() == "meta" and (attributes.get("name") or "").lower() == "generator":
            content = attributes.get("content")
            if content:
                self.generators.append(content)
        elif tag.lower() == "script":
            source = attributes.get("src")
            if source and _is_run(attributes.get("type")):
                self.script_sources.append(source)
        elif tag.lower() == "img":
            image = attributes.get("src")
            if image:
                self.image_sources.append(image)
        elif tag.lower() == "link":
            reference = attributes.get("href")
            if reference:
                self.link_hrefs.append(reference)
        elif tag.lower() == "html":
            self.html_attributes.extend(name for name in attributes)

    def _keep_link(self, target: str) -> None:
        # "#top" stays on the page, "/a#1" and "/a#2" lead to the same one: they count once at most.
        address = target.partition("#")[0]
        if not address or address in self._links:
            return
        if len(self._links) < MAX_LINKS_PER_PAGE:
            self._links[address] = None
        else:
            self.links_ignored = True

    def handle_endtag(self, tag: str) -> None:
        self._check_time()
        if tag.lower() == "textarea":
            self._in_textarea = False
        elif tag.lower() == "template" and self._templates and not self._in_textarea:
            self._templates -= 1

    # The other pieces of a page hold nothing to keep, but reading them takes time too.

    def handle_data(self, data: str) -> None:
        self._check_time()

    def handle_comment(self, data: str) -> None:
        self._check_time()

    def handle_decl(self, decl: str) -> None:
        self._check_time()

    def handle_pi(self, data: str) -> None:
        self._check_time()

    def unknown_decl(self, data: str) -> None:
        self._check_time()


def parse_html(content: bytes, check_time: Callable[[], None] = _no_limit) -> ObservationHTMLParser:
    """Reads a page, in one pass. If the time runs out, what precedes is kept."""
    page = ObservationHTMLParser(check_time)
    try:
        page.feed(content.decode("utf-8", errors="replace"))
        page.close()
    except TimeoutError:
        page.complete = False
    return page
