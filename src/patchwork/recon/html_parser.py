from html.parser import HTMLParser


class ObservationHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.generators: list[str] = []
        self.script_sources: list[str] = []
        self.links: list[str] = []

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
        elif tag.lower() == "a":
            target = attributes.get("href")
            if target:
                self.links.append(target)


def parse_html(content: bytes) -> ObservationHTMLParser:
    parser = ObservationHTMLParser()
    parser.feed(content.decode("utf-8", errors="replace"))
    parser.close()
    return parser
