"""HTML parser shared by every module that reads a page of the target."""

from html.parser import HTMLParser


class TolerantHTMLParser(HTMLParser):
    """``HTMLParser`` that never gives up on a page because of a malformed ``<![`` section.

    Some releases of Python 3.12, such as 3.12.10, raise ``AssertionError`` on ``<![ x]>``: a single
    one, anywhere in a page, would stop the whole scan. Browsers and later releases read it as a
    comment that ends at the next ``>``. This class does the same, so what follows is still read.
    """

    def parse_html_declaration(self, i: int) -> int:
        try:
            return super().parse_html_declaration(i)
        except AssertionError:
            return self.parse_bogus_comment(i)
