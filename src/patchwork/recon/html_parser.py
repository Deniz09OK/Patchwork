from collections.abc import Callable

from patchwork.markup import TolerantHTMLParser

#: Different links kept for one page: far more than a scan follows, with 100 pages at most.
MAX_LINKS_PER_PAGE = 5000


def _no_limit() -> None:
    """For a page that is read outside a scan."""


class ObservationHTMLParser(TolerantHTMLParser):
    """Keeps the elements of a page that the crawler and the detectors use.

    ``check_time`` is called for each piece of the page. It raises ``TimeoutError`` to stop.
    """

    def __init__(self, check_time: Callable[[], None] = _no_limit) -> None:
        super().__init__(convert_charrefs=True)
        self._check_time = check_time
        self._links: dict[str, None] = {}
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
        if tag.lower() == "meta" and (attributes.get("name") or "").lower() == "generator":
            content = attributes.get("content")
            if content:
                self.generators.append(content)
        elif tag.lower() == "script":
            source = attributes.get("src")
            if source:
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
        elif tag.lower() == "a":
            self._keep_link(attributes.get("href") or "")

    def _keep_link(self, target: str) -> None:
        # "#top" stays on the page, "/a#1" and "/a#2" lead to the same one: they count once at most.
        address = target.partition("#")[0]
        if not address or address in self._links:
            return
        if len(self._links) < MAX_LINKS_PER_PAGE:
            self._links[address] = None
        else:
            self.links_ignored = True

    # The other pieces of a page hold nothing to keep, but reading them takes time too.

    def handle_endtag(self, tag: str) -> None:
        self._check_time()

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
