from patchwork.markup import TolerantHTMLParser


class ObservationHTMLParser(TolerantHTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.generators: list[str] = []
        self.script_sources: list[str] = []
        self.links: list[str] = []
        self.link_hrefs: list[str] = []
        self.image_sources: list[str] = []
        self.html_attributes: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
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
            target = attributes.get("href")
            if target:
                self.links.append(target)


def parse_html(content: bytes) -> ObservationHTMLParser:
    parser = ObservationHTMLParser()
    parser.feed(content.decode("utf-8", errors="replace"))
    parser.close()
    return parser
