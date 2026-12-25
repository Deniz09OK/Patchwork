"""HTML parser shared by every module that reads a page of the target."""

import re
from html.parser import HTMLParser

#: A decimal character reference with more digits than the last character of Unicode, U+10FFFF.
_LONG_REFERENCE = re.compile(r"&#([0-9]{8,});?")


class TolerantHTMLParser(HTMLParser):
    """``HTMLParser`` that reads malformed and unfinished markup as browsers do, in every version.

    Some releases of Python, such as 3.12.10, do not:

    - they raise ``AssertionError`` on ``<![ x]>``, which would stop the whole scan, and look for a
      later ``]>`` after ``<![endif]-->``;
    - at the end of a page, they read an unfinished tag or comment again as text and tags. This
      takes a quadratic time, and brings back the tags that an unclosed comment hides.

    And in every release, a character reference of thousands of digits raises ``ValueError``.
    """

    def feed(self, data: str) -> None:
        """Reads a whole page: a reference that is cut between two calls would not be found.

        A reference to a character that does not exist gives U+FFFD, whatever its length.
        """
        super().feed(_LONG_REFERENCE.sub(_short_reference, data))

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


def _short_reference(reference: re.Match[str]) -> str:
    digits = reference[1].lstrip("0")  # zeros do not change the character: "&#00000065;" is "A"
    return "\ufffd" if len(digits) > 7 else f"&#{digits or '0'};"
