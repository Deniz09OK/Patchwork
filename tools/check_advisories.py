"""Compares the rules of nginx and Apache with the official pages of advisories.

    uv run python tools/check_advisories.py

It reads the two pages, computes what the rules ``nginx-stable``, ``nginx-mainline`` and
``apache-2-4`` should contain, and compares ``fixed_in``, ``affected`` and ``cves``. It changes no
file: a person corrects the rule, in a PR.

Exit code: 0 if every rule is up to date, 1 if at least one must change, 2 if a page or a rule could
not be read or understood. A page is never understood in part: what this script does not recognize
gives code 2, because a CVE that it would ignore could make it say "up to date" by mistake.

The pages are untrusted: the output only quotes CVE and version numbers that have the strict form.
"""

import argparse
import asyncio
import re
import sys
from collections.abc import Callable, Sequence
from datetime import date
from html.parser import HTMLParser
from pathlib import Path
from typing import NamedTuple

import httpx

from patchwork.remediation.schema import ComponentEntry, VersionRange
from patchwork.remediation.validate import validate_knowledge_base

KNOWLEDGE = Path(__file__).resolve().parent.parent / "knowledge"
NGINX_URL = "https://nginx.org/en/security_advisories.html"
APACHE_URL = "https://httpd.apache.org/security/vulnerabilities_24.html"
MAX_SECONDS = 30.0  # for a whole page
MAX_BYTES = 2_000_000  # the longest page has 258 kB

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,10}")
_ANY_CVE = re.compile(r"CVE-[0-9][0-9-]*", re.IGNORECASE)  # also in a link or in a wrong form
_NUMBER = r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}"
_FIXED = re.compile(rf"({_NUMBER})\+")
_RANGE = re.compile(rf"(?:nginx/Windows )?({_NUMBER})(?:-({_NUMBER}))?")
_APACHE_SECTION = re.compile(r"Fixed in Apache HTTP Server (2\.4\.[0-9]{1,5})")
_APACHE_COUNT = re.compile(r"Released [0-9]{4}-[0-9]{2}-[0-9]{2} · ([0-9]{1,5}) CVEs?: .*")

Version = tuple[int, ...]


class PageError(Exception):
    """A page that cannot be read or understood. The message never quotes the page."""


class Expected(NamedTuple):
    """What a rule should contain, according to its page."""

    fixed_in: str
    start: str | None  # the first affected version, if the rule has one
    cves: frozenset[str]


class _Blocks(HTMLParser):
    """The text of each element of ``tags``, in order. ``<br>`` starts a new line."""

    def __init__(self, page: str, *tags: str) -> None:
        super().__init__()
        self.blocks: list[tuple[str, str]] = []
        self.anchors: set[str] = set()  # the links to a place of the same page
        self._tags = tags
        self._open: str | None = None
        self._text = ""
        try:
            self.feed(page)
            self.close()
        except AssertionError:  # some releases of Python, on a malformed declaration
            raise PageError("its HTML is malformed") from None
        if self._open is not None:
            raise PageError("an element is not closed")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "br":
            self._text += "\n"
        if tag == "a":
            self.anchors |= {
                value[1:]
                for name, value in attrs
                if name == "href" and value and value.startswith("#")
            }
        if tag in self._tags:
            if self._open is not None:
                raise PageError("an element is not closed")
            self._open, self._text = tag, ""

    def handle_endtag(self, tag: str) -> None:
        if tag == self._open:
            lines = (" ".join(line.split()) for line in self._text.split("\n"))
            self.blocks.append((tag, "\n".join(line for line in lines if line)))
            self._open = None

    def handle_data(self, data: str) -> None:
        self._text += data.replace("\n", " ")


# --- The two pages ---


def nginx_rules(page: str) -> dict[str, Expected]:
    """The rules ``nginx-stable`` and ``nginx-mainline``, from the page of nginx."""
    _check_end(page)
    content = page.partition("<h2>nginx security advisories</h2>")[2].partition('id="footer"')[0]
    advisories = [_nginx_advisory(text) for _, text in _Blocks(content, "li").blocks]
    if not advisories or len(advisories) != page.count("Not vulnerable:"):
        raise PageError("the list of advisories does not have the expected form")
    found = {cve for advisory in advisories for cve in advisory.cves}
    for item in sorted(set(_ANY_CVE.findall(page))):
        if not _CVE.fullmatch(item.upper()):
            raise PageError("a CVE number does not have the expected form")
        if item.upper() not in found:
            raise PageError(f"{item.upper()} is not in an advisory that this script understands")

    versions = {version for advisory in advisories for version in advisory.fixed}
    stable = max((item for item in versions if item[1] % 2 == 0), default=None)
    mainline = max((item for item in versions if item[1] % 2 == 1), default=None)
    if stable is None or mainline is None:
        raise PageError("it names no stable version, or no mainline version")
    branch = (*mainline[:2], 0)
    cves: dict[Version, set[str]] = {stable: set(), mainline: set()}
    for advisory in advisories:
        if not advisory.cves or not advisory.fixed:  # no CVE number, or no version fixes it
            continue
        rules = []
        if any(start < stable for start, _ in advisory.affected):
            rules.append(stable)
        if any(end >= branch for _, end in advisory.affected):
            rules.append(mainline)
        if not rules:
            raise PageError(f"{advisory.name} belongs to no rule")
        for version in rules:
            if not _has_the_fix(version, advisory.fixed):
                raise PageError(f"{advisory.name} is not fixed in {_text(version)}")
            cves[version] |= advisory.cves
    return {
        "nginx-stable": Expected(_text(stable), None, frozenset(cves[stable])),
        "nginx-mainline": Expected(_text(mainline), _text(branch), frozenset(cves[mainline])),
    }


class _Advisory(NamedTuple):
    name: str
    cves: frozenset[str]
    fixed: tuple[Version, ...]  # empty: no version fixes it
    affected: tuple[tuple[Version, Version], ...]


def _nginx_advisory(text: str) -> _Advisory:
    """Its lines: title, links, "Not vulnerable: ...", "Vulnerable: ...", then the patches."""
    lines = text.split("\n")
    cves = frozenset(_CVE.findall(" ".join(lines[1:])))
    name = ", ".join(sorted(cves)) or "an advisory without a CVE number"
    places = [index for index, line in enumerate(lines) if line.startswith("Not vulnerable: ")]
    if len(places) != 1 or places[0] == 0 or (not cves and "CVE" in text.upper()):
        raise PageError(f"{name} does not have the expected form")
    fixed_line, *rest = lines[places[0] :]
    if (
        not rest
        or not rest[0].startswith("Vulnerable: ")
        or not all(line.startswith("The patch ") for line in rest[1:])
    ):
        raise PageError(f"{name} does not have the expected form")
    fixed_text, affected_text = fixed_line.partition(": ")[2], rest[0].partition(": ")[2]
    if fixed_text == "none":
        return _Advisory(name, cves, (), ())
    fixed = [_FIXED.fullmatch(item) for item in fixed_text.split(", ")]
    affected = [_RANGE.fullmatch(item) for item in affected_text.split(", ")]
    ranges = tuple(
        (_version(item[1]), _version(item[2] or item[1])) for item in affected if item is not None
    )
    if None in fixed or None in affected or any(start > end for start, end in ranges):
        raise PageError(f"the versions of {name} do not have the expected form")
    return _Advisory(name, cves, tuple(_version(item[1]) for item in fixed if item), ranges)


def _has_the_fix(version: Version, fixed: Sequence[Version]) -> bool:
    """ "1.31.11+, 1.30.9+" means: from 1.30.9 in the branch 1.30, and from 1.31.11."""
    return version >= max(fixed) or any(
        item[:2] == version[:2] and item <= version for item in fixed
    )


def apache_rules(page: str) -> dict[str, Expected]:
    """The rule ``apache-2-4``, from the page of Apache."""
    _check_end(page)
    parsed = _Blocks(page, "h1", "h3", "p")
    sections: dict[str, tuple[int, list[str]]] = {}  # version: announced number of CVEs, CVEs
    current: str | None = None
    blocks = iter(parsed.blocks)
    for tag, text in blocks:
        if tag == "h1" and text.startswith("Fixed in"):
            title = _APACHE_SECTION.fullmatch(text)
            if title is None or title[1] in sections:
                raise PageError("the title of a section does not have the expected form")
            current = title[1]
            following, summary = next(blocks, ("", ""))
            count = _APACHE_COUNT.fullmatch(summary)
            if following != "p" or count is None:
                raise PageError(f"the section {current} does not announce its number of CVEs")
            sections[current] = int(count[1]), []
        elif tag == "h3":
            cve = re.match(rf"({_CVE.pattern}) \(", text)  # the title can name another one
            if cve is None or current is None:
                raise PageError("the title of an advisory does not have the expected form")
            sections[current][1].append(cve[1])
    if not sections:
        raise PageError("it has no section")
    for version, (announced, cves) in sections.items():
        read = len(set(cves))
        if read != announced:
            raise PageError(f"the section {version} announces {announced} CVE(s), not {read}")
    if {item for item in parsed.anchors if item[:1].isdigit()} != set(sections):
        raise PageError("its index does not have the same versions as its sections")
    fixed_in = max(sections, key=_version)
    found = frozenset(cve for _, cves in sections.values() for cve in cves)
    return {"apache-2-4": Expected(fixed_in, "2.4.0", found)}


def _check_end(page: str) -> None:
    if not page.rstrip().endswith("</html>"):
        raise PageError("it is empty or cut")


def _version(text: str) -> Version:
    return tuple(int(item) for item in text.split("."))


def _text(version: Version) -> str:
    return ".".join(str(item) for item in version)


# --- Comparison ---


def differences(rule: ComponentEntry, expected: Expected) -> list[str]:
    """What must change in the rule. Empty: it is up to date."""
    changes = []
    if rule.fixed_in != expected.fixed_in:
        changes.append(f"fixed_in {expected.fixed_in} instead of {rule.fixed_in}")
    affected = VersionRange(
        version_start_including=expected.start, version_end_excluding=expected.fixed_in
    )
    if rule.affected != affected:
        start = f"from {expected.start} to" if expected.start else "everything"
        changes.append(f"affected: {start} before {expected.fixed_in}")
    added, removed = expected.cves - set(rule.cves), set(rule.cves) - expected.cves
    if added:
        changes.append(f"CVEs to add: {', '.join(sorted(added))}")
    if removed:
        changes.append(f"CVEs to remove: {', '.join(sorted(removed))}")
    return changes


PAGES: dict[str, tuple[Callable[[str], dict[str, Expected]], tuple[str, ...]]] = {
    NGINX_URL: (nginx_rules, ("nginx-stable", "nginx-mainline")),
    APACHE_URL: (apache_rules, ("apache-2-4",)),
}


async def read_page(client: httpx.AsyncClient, url: str) -> str:
    """The text of a page. A redirection is refused: the page would be another one."""
    content = b""
    try:
        async with asyncio.timeout(MAX_SECONDS), client.stream("GET", url) as response:
            if response.status_code != 200:
                raise PageError(f"the server answered HTTP {response.status_code}")
            if response.headers.get("Content-Encoding", "identity") != "identity":
                raise PageError("it is compressed, which was not asked for")
            async for chunk in response.aiter_raw():
                content += chunk
                if len(content) > MAX_BYTES:
                    raise PageError("it is too long")
        return content.decode("utf-8")
    except TimeoutError:
        raise PageError(f"no complete answer after {MAX_SECONDS:g} seconds") from None
    except httpx.HTTPError as error:
        raise PageError(f"it cannot be read ({type(error).__name__})") from None
    except UnicodeDecodeError:
        raise PageError("it is not in UTF-8") from None


async def check(knowledge: Path, transport: httpx.AsyncBaseTransport | None = None) -> int:
    """Prints one line for each rule, and returns the exit code."""
    base = validate_knowledge_base(knowledge, today=date.today())
    rules = {
        item.entry.id: item.entry for item in base.entries if isinstance(item.entry, ComponentEntry)
    }
    code = 0
    async with httpx.AsyncClient(
        transport=transport, headers={"Accept-Encoding": "identity"}, follow_redirects=False
    ) as client:
        for url, (parse, names) in PAGES.items():
            try:
                expected = parse(await read_page(client, url))
            except PageError as error:
                print(f"{', '.join(names)}: not checked. {url}: {error}.", file=sys.stderr)
                code = 2
                continue
            for name in names:
                rule = rules.get(name)
                if rule is None:
                    print(f"{name}: not checked. The rule is missing or invalid.", file=sys.stderr)
                    code = 2
                elif changes := differences(rule, expected[name]):
                    print(f"{name}: to change. {'; '.join(changes)}.")
                    code = max(code, 1)
                else:
                    print(f"{name}: up to date ({rule.fixed_in}, {len(rule.cves)} CVEs).")
    return code


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare the rules of nginx and Apache with the official advisories.",
        epilog="Exit code: 0 up to date, 1 a rule must change, 2 something could not be read.",
    )
    parser.parse_args(arguments)
    return asyncio.run(check(KNOWLEDGE))


if __name__ == "__main__":
    raise SystemExit(main())
