"""Rules shared by the detectors for the values that the target chooses."""

import re
from collections import Counter
from collections.abc import Iterable
from urllib.parse import SplitResult, urljoin, urlsplit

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

#: The longest name of the DNS.
MAX_HOST_LENGTH = 253


def component(
    name: str,
    version: str | None,
    evidence: Evidence,
    confidence: Confidence = Confidence.PROBABLE,
) -> Component:
    """A detected component. A version that is too long to be real is unknown."""
    if version is not None and len(version) > MAX_VERSION_LENGTH:
        version = None
    return Component(name=name, version=version, evidence=(evidence,), confidence=confidence)


def first_proofs(components: Iterable[Component]) -> tuple[Component, ...]:
    """The components without the proofs that exceed ``MAX_PROOFS_PER_PAGE``."""
    kept = []
    proofs: Counter[tuple[str, str | None]] = Counter()
    for found in dict.fromkeys(components):  # a page often loads the same file twice
        proofs[found.name, found.version] += 1
        if proofs[found.name, found.version] <= MAX_PROOFS_PER_PAGE:
            kept.append(found)
    return tuple(kept)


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


def is_readable(page_url: str, url: str) -> bool:
    """Whether an address can be resolved. Another one, such as ``http://[``, loads nothing."""
    try:
        urljoin(page_url, url)
    except ValueError:
        return False
    return True


def site_path(page_url: str, url: str) -> str:
    """The path of an address that is on the site of the page. It is empty for another site.

    The site is the host of the page, with or without "www.", and its subdomains.
    """
    try:
        address = urlsplit(urljoin(page_url, url))
        site, host = _host(urlsplit(page_url)), _host(address)
    except ValueError:
        return ""
    return address.path if host == site or host.endswith(f".{site}") else ""


def _host(address: SplitResult) -> str:
    """The host without "www.", in the form of the DNS."""
    host = address.hostname or ""
    if len(host) > MAX_HOST_LENGTH:
        return ""
    if not host.isascii():  # "école.example" is "xn--cole-9oa.example"
        host = host.encode("idna").decode("ascii")
    return host.removeprefix("www.") if host.count(".") > 1 else host  # "www.com" is a site
