"""HTML parser shared by every module that reads a page of the target."""

from html.parser import HTMLParser


class TolerantHTMLParser(HTMLParser):
    """``HTMLParser`` that reads malformed and unfinished markup as browsers do, in every version.

    Some releases of Python, such as 3.12.10, do not:

    - they raise ``AssertionError`` on ``<![ x]>``, which would stop the whole scan, and look for a
      later ``]>`` after ``<![endif]-->``;
    - at the end of a page, they read an unfinished tag or comment again as text and tags. This
      takes a quadratic time, and brings back the tags that an unclosed comment hides.
    """

    def parse_html_declaration(self, i: int) -> int:
        """A ``<![`` section ends at the next ``>``. CDATA is left to the standard parser."""
        if self.rawdata.startswith("<![", i) and not self.rawdata.startswith("<![CDATA[", i):
            return self.parse_bogus_comment(i)
        return super().parse_html_declaration(i)

    def close(self) -> None:
        """Drops the unfinished tag or comment that ends the page. An open script is only text."""
        if self.cdata_elem is None and self.rawdata.startswith("<"):
            self.rawdata = ""
        super().close()
