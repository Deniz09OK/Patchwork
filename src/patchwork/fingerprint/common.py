"""Rules shared by the detectors for the values that the target chooses."""

import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from functools import cached_property
from urllib.parse import urljoin, urlsplit

from patchwork.addresses import MAX_HOST_LENGTH, check_address
from patchwork.models import Component, Confidence, Evidence

#: One to four numbers, read whole: what follows never shortens them. A cut version would be
#: another version, with CVEs that do not concern the target.
NUMBERS = r"[0-9]++(?:\.[0-9]++){0,3}+(?!\.[0-9])"
VERSION = rf"({NUMBERS})"
#: What follows the version in a header. The proof keeps it, as in "2.4.38-3+deb10u3 (Debian)":
#: it says that the package comes from a distribution, which can fix a flaw without a new number.
SUFFIX = r"[^\s(),;]*+(?:\s*+\([^()]*+\))*+"
RELEASE = rf"/{VERSION}{SUFFIX}"

#: WordPress gives the version of its own jQuery in a parameter. The two groups are the parameter,
#: the only one that a report shows, and the version. Elsewhere, "ver" is often the one of the site.
WORDPRESS_JQUERY = re.compile(
    r"[^?#]*/wp-includes/js/jquery/jquery(?:\.min)?\.js"
    r"\?(?:[^#]*&)?(ver=([0-9]++\.[0-9]++\.[0-9]++)(?:-wp)?)(?=[&#]|$)",
    re.IGNORECASE,
)

#: Real versions are far shorter. A longer one is unknown.
MAX_VERSION_LENGTH = 64

#: Different proofs kept for one version of a technology on one page: a few are enough, and the
#: size of the reports stays bounded. The proofs without a version are counted apart.
MAX_PROOFS_PER_PAGE = 10

#: Different versions kept for one technology in a whole scan: the NVD is asked about each one,
#: every 6 seconds without a key.
MAX_VERSIONS = 10

#: Elements of a page that are analyzed even if the time of the scan is exceeded. The time can run
#: out while the page is read: what was read of an ordinary page is then not lost.
ALWAYS_ANALYZED = 100


class TimeLimit:
    """Gives the elements of a page to analyze, until the time of the scan runs out."""

    def __init__(self, check_time: Callable[[], None] = lambda: None) -> None:
        self._check_time = check_time  # raises ``TimeoutError`` to stop
        #: False if the time ran out: the next elements were not given.
        self.complete = True

    def each(self, elements: Iterable[str]) -> Iterator[str]:
        try:
            for number, element in enumerate(elements):
                if number >= ALWAYS_ANALYZED:
                    self._check_time()
                yield element
        except TimeoutError:
            self.complete = False


class PageComponents:
    """The components that one page shows, in order.

    What exceeds the limits is not even created: a page can hold thousands of addresses.
    """

    def __init__(self, page_url: str) -> None:
        self._page_url = page_url
        self._kept: dict[Component, None] = {}
        self._proofs: Counter[tuple[str, str | None]] = Counter()
        self._versions: Counter[str] = Counter()

    def __iter__(self) -> Iterator[Component]:
        return iter(self._kept)

    def add(
        self,
        name: str,
        version: str | None,
        source: str,
        detail: str,
        confidence: Confidence = Confidence.PROBABLE,
    ) -> None:
        """Adds a proof, unless there are enough. A version too long to be real is unknown."""
        if version is not None and len(version) > MAX_VERSION_LENGTH:
            version = None
        if not self._is_full(name, version):
            evidence = Evidence(self._page_url, source, detail)
            self._keep(Component(name, version, (evidence,), confidence))

    def take(self, name: str, others: "PageComponents") -> None:
        """Adds what other components of the page say about one technology."""
        for found in others:
            if found.name == name and not self._is_full(name, found.version):
                self._keep(found)

    def has_unknown_version(self, name: str) -> bool:
        """Whether a proof without a version was already added."""
        return self._proofs[name, None] > 0

    def _is_full(self, name: str, version: str | None) -> bool:
        proofs = self._proofs[name, version]
        if version is not None and not proofs:
            # One version more than a scan keeps: enough to report that others are ignored.
            return self._versions[name] > MAX_VERSIONS
        return proofs >= MAX_PROOFS_PER_PAGE

    def _keep(self, found: Component) -> None:
        if found in self._kept:  # two addresses can lead to the same file
            return
        self._kept[found] = None
        key = found.name, found.version
        if found.version is not None and not self._proofs[key]:
            self._versions[found.name] += 1
        self._proofs[key] += 1


class VersionLimit:
    """Keeps the first ``MAX_VERSIONS`` versions of each technology of a scan."""

    def __init__(self) -> None:
        self._versions: dict[str, set[str]] = {}
        self._exceeded: set[str] = set()

    def keep(self, components: Iterable[Component]) -> tuple[tuple[Component, ...], list[str]]:
        """The components of a page that are kept, and the technologies that exceed the limit.

        A technology is given once: for the first page with a version that is ignored.
        """
        kept, exceeded = [], []
        for found in components:
            versions = self._versions.setdefault(found.name, set())
            if found.version is not None and found.version not in versions:
                if len(versions) == MAX_VERSIONS:
                    if found.name not in self._exceeded:
                        self._exceeded.add(found.name)
                        exceeded.append(found.name)
                    continue
                versions.add(found.version)
            kept.append(found)
        return tuple(kept), exceeded


class Site:
    """The site of a page: its host, with or without "www.", and the subdomains.

    The name of an international host has two forms, "école.example" and "xn--cole-9oa.example".
    Only the name of the page is converted, once. The others are compared with both, as they are.
    """

    def __init__(self, page_url: str) -> None:
        self.page_url = page_url
        self._names = _both_forms(page_url)

    def holds(self, host: str) -> bool:
        if len(host) > MAX_HOST_LENGTH or ".." in host:
            return False  # not a name of the DNS
        return any(host == name or host.endswith(f".{name}") for name in self._names)


class Address:
    """An address written in a page. It is resolved once at most, if a rule needs it."""

    def __init__(self, source: str, site: Site) -> None:
        self.source = source
        self._site = site

    @property
    def resolved(self) -> str | None:
        """The whole address, or None if it cannot be read or is too long."""
        return self._reading[0]

    @property
    def site_path(self) -> str:
        """The path of an address that is on the site of the page. It is empty for another site."""
        return self._reading[1]

    @cached_property
    def _reading(self) -> tuple[str | None, str]:
        try:
            check_address(self.source)
            whole = urljoin(self._site.page_url, self.source)
            check_address(whole)
            parts = urlsplit(whole)
        except ValueError:  # "http://[" loads nothing
            return None, ""
        return whole, parts.path if self._site.holds(parts.hostname or "") else ""


def _both_forms(page_url: str) -> set[str]:
    """The name of the host without "www.", as it is written and in its other form."""
    try:
        host = urlsplit(page_url).hostname or ""
    except ValueError:
        return set()
    name = host.removeprefix("www.") if host.count(".") > 1 else host  # "www.com" is a site
    try:
        return {name, _with_accents(name) if name.isascii() else name.encode("idna").decode()}
    except UnicodeError:
        return {name}


def _with_accents(name: str) -> str:
    return ".".join(
        label[4:].encode().decode("punycode") if label.startswith("xn--") else label
        for label in name.split(".")
    )
