"""Compares the rules of nginx, Apache, PHP and WordPress with the official advisories.

    uv run python tools/check_advisories.py

It reads the official pages, computes what the rules of these four components should contain, and
compares ``fixed_in``, ``also_fixed_in``, ``affected`` and ``cves``. It changes no file: a person
corrects the rule, in a PR.

Exit code: 0 if every rule is up to date, 1 if at least one must change, 2 if a page or a rule could
not be read or understood. A page is never understood in part: what this script does not recognize
gives code 2, because a CVE that it would ignore could make it say "up to date" by mistake.

The pages are untrusted: the output only quotes CVE and version numbers that have the strict form.
They are public: no key and no token is used.
"""

import argparse
import asyncio
import json
import re
import sys
from collections.abc import Awaitable, Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from datetime import date, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import urlsplit

import httpx

from patchwork.remediation.schema import ComponentEntry, VersionRange
from patchwork.remediation.validate import validate_knowledge_base

KNOWLEDGE = Path(__file__).resolve().parent.parent / "knowledge"
NGINX_URL = "https://nginx.org/en/security_advisories.html"
APACHE_URL = "https://httpd.apache.org/security/vulnerabilities_24.html"
PHP_CHANGELOGS = {major: f"https://www.php.net/ChangeLog-{major}.php" for major in (5, 7, 8)}
PHP_ADVISORIES = (
    "https://api.github.com/repos/php/php-src/security-advisories?state=published&per_page=100"
)
PHP_STATES = "https://www.php.net/releases/states.php"  # releases/active.php is late
WORDPRESS_VERSIONS = "https://api.wordpress.org/core/stable-check/1.0/"
WORDPRESS_ADVISORIES = (
    "https://api.github.com/repos/WordPress/wordpress-develop/security-advisories"
    "?state=published&per_page=100"
)
WORDPRESS_NVD = (
    "https://services.nvd.nist.gov/rest/json/cves/2.0"
    "?virtualMatchString=cpe:2.3:a:wordpress:wordpress&resultsPerPage=2000"
)
MAX_SECONDS = 30.0  # for a whole page
MAX_BYTES = 2_000_000  # the longest page has 1.1 MB
# Higher limits for one address: the NVD takes up to 20 seconds to send 3.1 MB.
LIMITS = {WORDPRESS_NVD: (120.0, 12_000_000)}
MAX_LISTS = 20  # pages of 100 advisories

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,10}")
# Also in a link, or in a wrong form: a changelog of PHP has a "CVE 2013-2110".
_ANY_CVE = re.compile(r"CVE[-_\s]*([0-9][0-9-]*)", re.IGNORECASE)
_NUMBER = r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}"
_FIXED = re.compile(rf"({_NUMBER})\+")
_RANGE = re.compile(rf"(?:nginx/Windows )?({_NUMBER})(?:-({_NUMBER}))?")
_APACHE_SECTION = re.compile(r"Fixed in Apache HTTP Server (2\.4\.[0-9]{1,5})")
_APACHE_COUNT = re.compile(r"Released [0-9]{4}-[0-9]{2}-[0-9]{2} · ([0-9]{1,5}) CVEs?: .*")

Version = tuple[int, ...]


class PageError(Exception):
    """A page that cannot be read or understood. The message never quotes the page."""

    def __init__(self, cause: str, url: str | None = None) -> None:
        super().__init__(cause if url is None else f"{url}: {cause}")


class Expected(NamedTuple):
    """What a rule should contain, according to its page."""

    fixed_in: str
    start: str | None  # the first affected version, if the rule has one
    cves: frozenset[str]  # empty: there is nothing to write in a rule yet
    end: str | None = None  # the first version that is not affected, if it is not fixed_in
    also_fixed_in: tuple[str, ...] = ()
    later: frozenset[str] = frozenset()  # CVEs fixed after fixed_in: only named, never in the rule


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


# --- nginx and Apache ---


def nginx_rules(page: str) -> dict[str, Expected]:
    """The rules ``nginx-stable`` and ``nginx-mainline``, from the page of nginx."""
    _check_end(page)
    content = page.partition("<h2>nginx security advisories</h2>")[2].partition('id="footer"')[0]
    advisories = [_nginx_advisory(text) for _, text in _Blocks(content, "li").blocks]
    if not advisories or len(advisories) != page.count("Not vulnerable:"):
        raise PageError("the list of advisories does not have the expected form")
    found = {cve for advisory in advisories for cve in advisory.cves}
    for cve in sorted(_named(page) - found):
        raise PageError(f"{cve} is not in an advisory that this script understands")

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


def _named(text: str) -> set[str]:
    """Every CVE that a text names, wherever it is."""
    cves = {f"CVE-{number}" for number in _ANY_CVE.findall(text)}
    if not all(_CVE.fullmatch(cve) for cve in cves):
        raise PageError("a CVE number does not have the expected form")
    return cves


def _version(text: str) -> Version:
    return tuple(int(item) for item in text.split("."))


def _text(version: Version) -> str:
    return ".".join(str(item) for item in version)


# --- PHP: the changelogs, the advisories and the state of the branches ---

# A sentence of a changelog says that a version fixes a CVE with one of these forms.
_PHP_FIXES = re.compile(
    rf"\((?P<alone>{_CVE.pattern}(?:, {_CVE.pattern})*)\)"
    rf"|\bFixe[sd] (?P<after>{_CVE.pattern})"
)
# The other sentences that name a CVE were read by a person, for each version. These ones say that
# the version fixes it.
PHP_READ_AS_FIXED = {
    "5.2.3": "CVE-2007-1900 CVE-2007-2756 CVE-2007-2872",
    "5.2.6": "CVE-2008-0599",
    "5.2.7": "CVE-2008-2665 CVE-2008-2666",
    "5.3.10": "CVE-2012-0830",
    "5.3.12": "CVE-2012-1823",
    "5.3.13": "CVE-2012-2311",
    "5.3.15": "CVE-2012-2688 CVE-2012-3365",
    "5.3.26": "CVE-2013-2110",
    "5.4.0": "CVE-2011-3389",
    "5.4.2": "CVE-2012-1823",
    "5.4.3": "CVE-2012-2311 CVE-2012-2329",
    "5.4.16": "CVE-2013-2110",
    "5.4.24": "CVE-2013-6712",
    "5.5.0": "CVE-2013-2110",
    "5.5.8": "CVE-2013-6712",
    "5.5.9": "CVE-2013-7226",
    "5.6.32": "CVE-2016-1283",
    "7.0.25": "CVE-2016-1283",
    "7.1.11": "CVE-2016-1283",
}
# These ones only cite it: an older fix, its correction, or a flaw of another program.
PHP_READ_AS_CITED = {
    "5.2.3": "CVE-2007-1887",
    "5.2.4": "CVE-2007-2872",
    "5.2.5": "CVE-2007-4783 CVE-2007-4840",
    "5.4.19": "CVE-2013-4248",
    "5.4.38": "CVE-2015-0235",
    "5.4.41": "CVE-2006-7243",
    "5.5.3": "CVE-2013-4248",
    "5.5.22": "CVE-2015-0235",
    "5.5.25": "CVE-2006-7243",
    "5.6.6": "CVE-2015-0235",
    "5.6.9": "CVE-2006-7243",
    "5.6.36": "CVE-2018-5712",
    "7.0.30": "CVE-2018-5712",
    "7.1.17": "CVE-2018-5712",
    "7.2.5": "CVE-2018-5712",
    "8.1.28": "CVE-2022-31629",
    "8.1.29": "CVE-2012-1823 CVE-2024-1874",
    "8.1.30": "CVE-2024-4577",
    "8.2.18": "CVE-2022-31629",
    "8.2.20": "CVE-2012-1823 CVE-2024-1874",
    "8.2.24": "CVE-2024-4577",
    "8.3.6": "CVE-2022-31629",
    "8.3.8": "CVE-2012-1823 CVE-2024-1874",
    "8.3.12": "CVE-2024-4577",
}
_PHP_BOUNDS = re.compile(rf"(?:(>=?) ?({_NUMBER}), )?(<=?) ?({_NUMBER})")
_PHP_INTERVAL = re.compile(rf"({_NUMBER}) - ({_NUMBER})")


class _ChangeLog(HTMLParser):
    """The sentences of each version: the text between two tags of a list, nested or not."""

    def __init__(self, page: str) -> None:
        super().__init__()
        self.sections: dict[str, list[str]] = {}
        self._current: list[str] | None = None
        self._text = ""
        try:
            self.feed(page)
            self.close()
        except AssertionError:  # some releases of Python, on a malformed declaration
            raise PageError("its HTML is malformed") from None
        if self._current is not None:
            raise PageError("a section is not closed")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._end_of_sentence(tag)
        attributes = dict(attrs)
        if tag == "section" and attributes.get("class") == "version":
            name = attributes.get("id") or ""
            if self._current is not None or name in self.sections:
                raise PageError("a section is not closed, or is there twice")
            self._current = self.sections[name] = []

    def handle_endtag(self, tag: str) -> None:
        self._end_of_sentence(tag)
        if tag == "section":
            self._current = None

    def handle_data(self, data: str) -> None:
        self._text += data

    def _end_of_sentence(self, tag: str) -> None:
        if tag == "br":
            self._text += " "
        if tag in ("section", "h3", "ul", "li"):
            if self._current is not None and self._text.strip():
                self._current.append(" ".join(self._text.split()))
            self._text = ""


def php_changelog(page: str, major: int) -> dict[Version, set[str]]:
    """The CVEs that each version fixes, according to the changelog of a major version."""
    _check_end(page)
    sections = _ChangeLog(page).sections
    fixes: dict[Version, set[str]] = {}
    seen: set[str] = set()
    for name, sentences in sections.items():
        seen |= _named("\n".join(sentences))
        if re.fullmatch(rf"{_NUMBER}(?:RC|b)[0-9]{{1,2}}", name):  # a test version
            continue
        if not re.fullmatch(_NUMBER, name) or _version(name)[0] != major:
            raise PageError("the name of a section does not have the expected form")
        if sentences[:1] != [f"Version {name}"]:
            raise PageError(f"the section {name} does not have the expected title")
        fixed = fixes[_version(name)] = set()
        read = PHP_READ_AS_FIXED.get(name, "").split()
        cited = PHP_READ_AS_CITED.get(name, "").split()
        for sentence in sentences:
            stated = {
                cve
                for match in _PHP_FIXES.finditer(sentence)
                for cve in _CVE.findall(match["alone"] or match["after"])
            }
            fixed |= stated
            for cve in sorted(_named(sentence) - stated):
                if cve in read:
                    fixed.add(cve)
                elif cve not in cited:
                    raise PageError(f"an unknown sentence of the section {name} names {cve}")
    if not fixes:
        raise PageError("it has no section")
    for cve in sorted(_named(page) - seen):
        raise PageError(f"{cve} is not in a section that this script understands")
    return fixes


class PhpAdvisory(NamedTuple):
    cve: str
    published: datetime
    fixed: frozenset[Version]  # empty: no version fixes it
    affected: tuple[Callable[[Version], bool], ...]


def php_advisories(page: str, seen: set[str]) -> list[PhpAdvisory]:
    """The advisories of a page that have a CVE number. ``seen``: those of the previous pages."""
    advisories = []
    for cve, item in _published(page, seen):
        if cve is None:
            continue
        products = _products(cve, item)
        try:
            fixed = [
                version
                for product in products
                for version in _php_patched(product.get("patched_versions"))
            ]
            affected = [
                _php_range(part)
                for product in products
                for part in _php_parts(_text_of(product, "vulnerable_version_range"))
            ]
        except (PageError, AttributeError):
            raise PageError(f"the versions of {cve} do not have the expected form") from None
        advisories.append(
            PhpAdvisory(cve, _moment(item, "published_at"), frozenset(fixed), tuple(affected))
        )
    return advisories


def _published(page: str, seen: set[str]) -> Iterator[tuple[str | None, dict[str, Any]]]:
    """Each advisory of a page of GitHub, with its CVE number if it has one."""
    items = _json(page)
    if not isinstance(items, list):
        raise PageError("it is not a list")
    for item in items:
        name = _text_of(item, "ghsa_id")
        if name in seen:
            raise PageError("an advisory is there twice")
        seen.add(name)
        if item.get("state") != "published" or item.get("withdrawn_at") is not None:
            raise PageError("an advisory is not published, or is withdrawn")
        cve = None if item.get("cve_id", "") is None else _text_of(item, "cve_id")
        if cve is not None and not _CVE.fullmatch(cve):
            raise PageError("a CVE number does not have the expected form")
        yield cve, item


def _products(name: str, item: Mapping[str, Any]) -> list[Any]:
    products = item.get("vulnerabilities")
    if not isinstance(products, list) or not products:
        raise PageError(f"{name} has no affected version")
    return products


def _php_patched(value: object) -> list[Version]:
    """ "8.1.29, 8.2.20, 8.3.8." Nothing, or "None": this branch has no fix."""
    text = "" if value is None else str(value).strip()
    if text in ("", "None"):
        return []
    items = text.removesuffix(".").split(", ")
    if not all(re.fullmatch(_NUMBER, item) for item in items):
        raise PageError("the fixed versions do not have the expected form")
    return [_version(item) for item in items]


def _php_parts(text: str) -> list[str]:
    """A list of "N - N" has one part for each of them. Any other form is a single part."""
    parts = text.strip().split(", ")
    return parts if all(_PHP_INTERVAL.fullmatch(part) for part in parts) else [text.strip()]


def _php_range(text: str) -> Callable[[Version], bool]:
    """Says whether a version is affected: "N", "N - N", "< N", ">= N, < N"..."""
    if re.fullmatch(_NUMBER, text):
        text = f">= {text}, <= {text}"
    elif interval := _PHP_INTERVAL.fullmatch(text):
        text = f">= {interval[1]}, <= {interval[2]}"
    bounds = _PHP_BOUNDS.fullmatch(text)
    if bounds is None:
        raise PageError("the affected versions do not have the expected form")
    low, high = _version(bounds[2] or "0.0.0"), _version(bounds[4])
    if low > high:
        raise PageError("the affected versions do not have the expected form")
    above, below = bounds[1] == ">", bounds[3] == "<"
    return lambda version: (
        (low < version if above else low <= version)
        and (version < high if below else version <= high)
    )


class PhpBranch(NamedTuple):
    supported: bool
    end: datetime  # of the security fixes


def php_branches(page: str) -> dict[Version, PhpBranch]:
    majors = _json(page)
    if not isinstance(majors, dict) or not all(isinstance(item, dict) for item in majors.values()):
        raise PageError("it does not have the expected form")
    branches = {}
    for major, items in majors.items():
        for name, item in items.items():
            if not re.fullmatch(r"[0-9]{1,5}\.[0-9]{1,5}", name) or name.split(".")[0] != major:
                raise PageError("the name of a branch does not have the expected form")
            if _version(name) < (min(PHP_CHANGELOGS),):  # no changelog is read for it
                continue
            state = _text_of(item, "state")
            if state not in ("stable", "security", "eol"):
                raise PageError(f"the state of the branch {name} is unknown")
            end = _moment(item, "security_support_end")
            branches[_version(name)] = PhpBranch(state != "eol", end)
    return branches


def php_rules(
    fixes: Mapping[Version, Iterable[str]],
    advisories: Iterable[PhpAdvisory],
    branches: Mapping[Version, PhpBranch],
) -> dict[str, Expected]:
    """One rule for each supported branch, and ``php-old-branches`` for the other ones."""
    supported = sorted(name for name, branch in branches.items() if branch.supported)
    ended = sorted(name for name, branch in branches.items() if not branch.supported)
    for name in sorted({version[:2] for version in fixes} - set(branches)):
        raise PageError(f"the branch {_text(name)} of PHP has a changelog, but no state")
    if not supported or not ended or ended[-1] > supported[0]:
        raise PageError("the supported branches of PHP do not follow the other ones")
    cves = {version: set(items) for version, items in fixes.items()}
    advisories = list(advisories)
    for advisory in advisories:
        for version in sorted(advisory.fixed):
            if version not in cves:
                raise PageError(
                    f"{advisory.cve} is fixed in PHP {_text(version)}, which has no changelog"
                )
            cves[version].add(advisory.cve)

    def of_branch(branch: Version) -> dict[Version, set[str]]:
        """Its versions that fix a CVE. What the first one fixes never affected the branch."""
        versions = sorted(version for version in cves if version[:2] == branch)
        if not versions:
            raise PageError(f"the branch {_text(branch)} of PHP has no changelog")
        return {version: cves[version] for version in versions[1:] if cves[version]}

    rules = {}
    for branch in supported:
        first = (*branch, 0)  # also for 8.4, whose first release is 8.4.1
        versions = of_branch(branch)
        rules[f"php-{branch[0]}-{branch[1]}"] = Expected(
            _text(max(versions, default=first)),
            _text(first),
            frozenset().union(*versions.values()),
        )

    oldest, last = of_branch(supported[0]), of_branch(ended[-1])
    if not oldest or not last:
        raise PageError("a branch of PHP has no version that fixes a CVE")
    target, end = max(oldest), max(last)
    fixed = frozenset().union(*(items for version, items in cves.items() if version <= target))
    # The last versions of the last ended branch have no known flaw, until an advisory that is
    # published after its end says that they have one. An older advisory, or one that the target
    # does not fix, can contain them only because it does not say that this branch is not affected.
    newest = [version for version in cves if version[:2] == ended[-1] and version >= end]
    if any(
        advisory.published > branches[ended[-1]].end
        and advisory.cve in fixed
        and any(affects(version) for affects in advisory.affected for version in newest)
        for advisory in advisories
    ):
        end = (*supported[0], 0)
    rules["php-old-branches"] = Expected(_text(target), None, fixed, _text(end))
    return rules


def _json(page: str) -> Any:
    try:
        return json.loads(page)
    except (ValueError, RecursionError):
        raise PageError("it is not valid JSON") from None


def _text_of(item: object, name: str) -> str:
    value = item.get(name) if isinstance(item, dict) else None
    if not isinstance(value, str):
        raise PageError(f'the field "{name}" is missing')
    return value


def _moment(item: object, name: str) -> datetime:
    try:
        moment = datetime.fromisoformat(_text_of(item, name))
    except ValueError:
        moment = datetime.min
    if moment.tzinfo is None:
        raise PageError(f'the field "{name}" is not a date')
    return moment


# --- WordPress: the state of its versions, its advisories and the NVD ---

# "7.2" is a complete version, equal to 7.2.0. Three old versions have four numbers.
_WORDPRESS_NUMBER = re.compile(r"[0-9]{1,5}(?:\.[0-9]{1,5}){1,3}")
_NVD_BOUNDS = {f"version{end}{kind}cluding" for end in ("Start", "End") for kind in ("In", "Ex")}
_WORDPRESS_CPE = "cpe:2.3:a:wordpress:wordpress:"  # wordpress_mu is another product


def _wordpress_version(text: object) -> Version:
    if not isinstance(text, str) or not _WORDPRESS_NUMBER.fullmatch(text):
        raise PageError("a version does not have the expected form")
    version = _version(text)
    return version + (0,) * (3 - len(version))


class WordPressVersions(NamedTuple):
    known: frozenset[Version]
    fixed_in: str
    also_fixed_in: tuple[str, ...]


def wordpress_versions(page: str) -> WordPressVersions:
    """The first versions without a known flaw: of WordPress, and of each older branch."""
    states = _json(page)
    if not isinstance(states, dict) or not states:
        raise PageError("it does not have the expected form")
    names: dict[Version, str] = {}
    for name, state in states.items():
        version = _wordpress_version(name)
        if version in names:
            raise PageError(f"the version {name} is there twice")
        if state not in ("insecure", "outdated", "latest"):
            raise PageError(f"the state of the version {name} is unknown")
        names[version] = name
    if [names[max(names)]] != [name for name, state in states.items() if state == "latest"]:
        raise PageError('its "latest" version is missing, is not alone, or is not the highest one')

    def first_safe(versions: Iterable[Version]) -> Version | None:
        """The lowest version from which no version is insecure."""
        found = None
        for version in sorted(versions, reverse=True):
            if states[names[version]] == "insecure":
                break
            found = version
        return found

    fixed_in = first_safe(names)
    assert fixed_in is not None  # the latest version is not insecure
    branches = sorted({version[:2] for version in names if version[:2] < fixed_in[:2]})
    older = [first_safe(item for item in names if item[:2] == branch) for branch in branches]
    return WordPressVersions(
        frozenset(names), names[fixed_in], tuple(names[item] for item in older if item is not None)
    )


class WordPressAdvisory(NamedTuple):
    cve: str | None
    fixed: frozenset[Version]  # empty: no version fixes it


def wordpress_advisories(page: str, seen: set[str]) -> list[WordPressAdvisory]:
    """The advisories of a page. Their affected versions have too many forms, and are not read."""
    advisories = []
    for cve, item in _published(page, seen):
        name = cve or "an advisory without a CVE number"
        products = _products(name, item)
        try:
            fixed = [
                _wordpress_version(version.strip())
                for product in products
                for version in (product["patched_versions"] or "").split(",")
                if version.strip()
            ]
        except (PageError, AttributeError, KeyError, TypeError):
            raise PageError(f"the versions of {name} do not have the expected form") from None
        advisories.append(WordPressAdvisory(cve, frozenset(fixed)))
    return advisories


def wordpress_nvd(page: str) -> dict[str, Version]:
    """The CVEs that a version fixes according to the NVD, with this version.

    The end of the highest affected range must be excluded. An included end is only the last version
    that someone tested, and an exact version is not the end of a range.
    """
    content = _json(page)
    items = content.get("vulnerabilities") if isinstance(content, dict) else None
    if not isinstance(items, list):
        raise PageError("it does not have the expected form")
    fixed = {}
    names = set()
    for item in items:
        cve = item.get("cve") if isinstance(item, dict) else None
        name = _text_of(cve, "id")
        if not isinstance(cve, dict) or not _CVE.fullmatch(name):
            raise PageError("a CVE number does not have the expected form")
        names.add(name)
        try:
            ends = _nvd_ends(cve)
        except (PageError, AttributeError, KeyError, TypeError):
            raise PageError(f"the versions of {name} do not have the expected form") from None
        if ends and not max(ends)[1]:
            fixed[name] = max(ends)[0]
    total = content.get("totalResults")
    if not total == len(names) == len(items) or not items:
        raise PageError("its number of CVEs is not the one that it announces")
    return fixed


def _nvd_ends(cve: Mapping[str, Any]) -> list[tuple[Version, bool]]:
    """The end of each range of WordPress that is affected, and whether the end is included."""
    ends = []
    cited = False
    for configuration in cve["configurations"]:
        for node in configuration["nodes"]:
            if configuration.get("negate") or node.get("negate"):
                raise PageError("a negation is not understood")
            for match in node["cpeMatch"]:
                criteria, vulnerable = match["criteria"], match["vulnerable"]
                if not isinstance(vulnerable, bool):
                    raise PageError("a range does not have the expected form")
                if not criteria.startswith(_WORDPRESS_CPE):
                    continue
                cited = True
                if not vulnerable:  # most often, the flaw is in a plugin
                    continue
                if any(name.startswith("version") and name not in _NVD_BOUNDS for name in match):
                    raise PageError("a range has an unknown limit")
                excluded, included = (
                    match.get(f"versionEnd{kind}") for kind in ("Excluding", "Including")
                )
                if excluded is not None and included is not None:
                    raise PageError("a range has two ends")
                if excluded is not None:
                    ends.append((_wordpress_version(excluded), False))
                elif included is not None:
                    ends.append((_wordpress_version(included), True))
                elif criteria.removeprefix(_WORDPRESS_CPE).startswith("*:"):
                    ends.append(((sys.maxsize,), True))  # every version, without an end
    if not cited:
        raise PageError("it does not name WordPress")
    return ends


def wordpress_rules(
    versions: WordPressVersions,
    advisories: Iterable[WordPressAdvisory],
    nvd: Mapping[str, Version],
) -> dict[str, Expected]:
    """The rule ``wordpress-core``. WordPress rarely gives a CVE number: the NVD has the others."""
    fixed_in = _wordpress_version(versions.fixed_in)
    cves = {cve for cve, version in nvd.items() if version <= fixed_in}
    for advisory in advisories:
        name = advisory.cve or "an advisory without a CVE number"
        for version in sorted(advisory.fixed):
            if version not in versions.known:
                raise PageError(
                    f"{name} is fixed in WordPress {_text(version)}, which is not in the list of "
                    "versions"
                )
            if version > fixed_in:
                raise PageError(
                    f"{name} is fixed in WordPress {_text(version)}, but the list of versions has "
                    f"no insecure version since {versions.fixed_in}"
                )
        if advisory.cve and advisory.fixed:
            cves.add(advisory.cve)
    return {
        "wordpress-core": Expected(
            versions.fixed_in,
            None,
            frozenset(cves),
            also_fixed_in=versions.also_fixed_in,
            later=frozenset(nvd) - cves,
        )
    }


# --- Comparison ---


def differences(rule: ComponentEntry | None, expected: Expected) -> list[str]:
    """What must change in the rule, or what a new one must contain. Empty: it is up to date."""
    changes = []
    if rule is None:
        changes.append(f"fixed_in {expected.fixed_in}")
    elif rule.fixed_in != expected.fixed_in:
        changes.append(f"fixed_in {expected.fixed_in} instead of {rule.fixed_in}")
    end = expected.end or expected.fixed_in
    affected = VersionRange(version_start_including=expected.start, version_end_excluding=end)
    if rule is None or rule.affected != affected:
        start = f"from {expected.start} to" if expected.start else "everything"
        changes.append(f"affected: {start} before {end}")
    branches = () if rule is None else rule.also_fixed_in
    if missing := [item for item in expected.also_fixed_in if item not in branches]:
        changes.append(f"also_fixed_in to add: {', '.join(missing)}")
    if extra := [item for item in branches if item not in expected.also_fixed_in]:
        changes.append(f"also_fixed_in to remove: {', '.join(extra)}")
    written = frozenset(() if rule is None else rule.cves)
    if added := expected.cves - written:
        changes.append(f"CVEs to add: {', '.join(sorted(added))}")
    if removed := written - expected.cves:
        changes.append(f"CVEs to remove: {', '.join(sorted(removed))}")
    return changes


class Page(NamedTuple):
    text: str
    following: str | None  # the next page of a list


@contextmanager
def _about(url: str) -> Iterator[None]:
    """Adds the address to the cause of an error."""
    try:
        yield
    except PageError as error:
        raise PageError(str(error), url) from None


async def read_page(client: httpx.AsyncClient, url: str) -> Page:
    """A page. A redirection is refused: the page would be another one."""
    content = b""
    seconds, size = LIMITS.get(url, (MAX_SECONDS, MAX_BYTES))
    try:
        async with (
            asyncio.timeout(seconds),
            client.stream("GET", url, timeout=seconds) as response,
        ):
            if response.status_code != 200:
                raise PageError(f"the server answered HTTP {response.status_code}")
            if response.headers.get("Content-Encoding", "identity") != "identity":
                raise PageError("it is compressed, which was not asked for")
            async for chunk in response.aiter_raw():
                content += chunk
                if len(content) > size:
                    raise PageError("it is too long")
            following = response.links.get("next", {}).get("url")
            if following is None and "next" in response.headers.get("Link", ""):
                raise PageError("the address of its next page does not have the expected form")
        return Page(content.decode("utf-8"), following)
    except TimeoutError:
        raise PageError(f"no complete answer after {seconds:g} seconds") from None
    except httpx.HTTPError as error:
        raise PageError(f"it cannot be read ({type(error).__name__})") from None
    except UnicodeDecodeError:
        raise PageError("it is not in UTF-8") from None


async def read_lists(client: httpx.AsyncClient, url: str) -> list[str]:
    """Every page of a list of advisories of GitHub."""
    pages = []
    for _ in range(MAX_LISTS):
        page = await read_page(client, url)
        pages.append(page.text)
        if page.following is None:
            return pages
        url = page.following
        if not url.startswith("https://") or urlsplit(url).netloc != "api.github.com":
            raise PageError("its next page is on another site")
    raise PageError("it has too many pages")


async def _nginx(client: httpx.AsyncClient) -> dict[str, Expected]:
    with _about(NGINX_URL):
        return nginx_rules((await read_page(client, NGINX_URL)).text)


async def _apache(client: httpx.AsyncClient) -> dict[str, Expected]:
    with _about(APACHE_URL):
        return apache_rules((await read_page(client, APACHE_URL)).text)


async def _php(client: httpx.AsyncClient) -> dict[str, Expected]:
    fixes: dict[Version, set[str]] = {}
    for major, url in PHP_CHANGELOGS.items():
        with _about(url):
            fixes |= php_changelog((await read_page(client, url)).text, major)
    advisories: list[PhpAdvisory] = []
    with _about(PHP_ADVISORIES):
        seen: set[str] = set()
        for text in await read_lists(client, PHP_ADVISORIES):
            advisories += php_advisories(text, seen)
        if not advisories:
            raise PageError("it has no advisory")
    with _about(PHP_STATES):
        branches = php_branches((await read_page(client, PHP_STATES)).text)
    return php_rules(fixes, advisories, branches)


async def _wordpress(client: httpx.AsyncClient) -> dict[str, Expected]:
    with _about(WORDPRESS_VERSIONS):
        versions = wordpress_versions((await read_page(client, WORDPRESS_VERSIONS)).text)
    advisories: list[WordPressAdvisory] = []
    with _about(WORDPRESS_ADVISORIES):
        seen: set[str] = set()
        for text in await read_lists(client, WORDPRESS_ADVISORIES):
            advisories += wordpress_advisories(text, seen)
        if not advisories:
            raise PageError("it has no advisory")
    with _about(WORDPRESS_NVD):
        nvd = wordpress_nvd((await read_page(client, WORDPRESS_NVD)).text)
    return wordpress_rules(versions, advisories, nvd)


#: The components whose rules follow official pages, and what reads these pages.
SOURCES: dict[str, Callable[[httpx.AsyncClient], Awaitable[dict[str, Expected]]]] = {
    "nginx": _nginx,
    "apache": _apache,
    "php": _php,
    "wordpress": _wordpress,
}


async def check(knowledge: Path, transport: httpx.AsyncBaseTransport | None = None) -> int:
    """Prints one line for each rule, and returns the exit code."""
    base = validate_knowledge_base(knowledge, today=date.today())
    code = 0
    async with httpx.AsyncClient(
        transport=transport, headers={"Accept-Encoding": "identity"}, follow_redirects=False
    ) as client:
        for component, read in SOURCES.items():
            rules = {
                item.entry.id: item.entry
                for item in base.entries
                if isinstance(item.entry, ComponentEntry) and item.entry.component == component
            }
            try:
                expected = await read(client)
            except PageError as error:
                names = ", ".join(rules) or component
                print(f"{names}: not checked. {error}.", file=sys.stderr)
                code = 2
                continue
            for name in dict.fromkeys([*expected, *rules]):
                if name not in rules and base.errors:
                    print(f"{name}: not checked. The rule is missing or invalid.", file=sys.stderr)
                    code = 2
                    continue
                item = expected.get(name)
                text, changed = _line(name, rules.get(name), item)
                print(f"{name}: {text}.")
                if item is not None and item.later:
                    print(
                        f"{name}: not in the rule, because the NVD says that they are fixed after "
                        f"{item.fixed_in}: {', '.join(sorted(item.later))}."
                    )
                code = max(code, int(changed))
    return code


def _line(name: str, rule: ComponentEntry | None, expected: Expected | None) -> tuple[str, bool]:
    """What to print about a rule, and whether a person has something to change."""
    if expected is None:
        return "to remove. The official pages have no supported branch for it", True
    if rule is None and not expected.cves:
        return "supported branch without a rule. No version of it fixes a CVE yet", False
    if changes := differences(rule, expected):
        return f"to {'add' if rule is None else 'change'}. {'; '.join(changes)}", True
    return f"up to date ({expected.fixed_in}, {len(expected.cves)} CVEs)", False


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare the rules with the official advisories of their components.",
        epilog="Exit code: 0 up to date, 1 a rule must change, 2 something could not be read.",
    )
    parser.parse_args(arguments)
    return asyncio.run(check(KNOWLEDGE))


if __name__ == "__main__":
    raise SystemExit(main())
