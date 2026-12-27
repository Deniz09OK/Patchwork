import re
from collections.abc import Iterable, Iterator

from patchwork.addresses import MAX_ADDRESS_LENGTH
from patchwork.fingerprint.common import (
    NUMBERS,
    RELEASE,
    VERSION,
    WORDPRESS_JQUERY,
    Address,
    PageComponents,
    Site,
    TimeLimit,
)
from patchwork.fingerprint.extended import detect_address, detect_extended
from patchwork.models import Component, Confidence, ReconObservation
from patchwork.recon.html_parser import ObservationHTMLParser, parse_html

_PHP = re.compile(rf"\bPHP{RELEASE}", re.IGNORECASE)
_HEADER_RULES = (
    ("server", "nginx", re.compile(rf"\bnginx(?:{RELEASE}|(?![\w-]))", re.IGNORECASE)),
    # "Apache Tomcat" is another product, which has its own rule.
    (
        "server",
        "apache",
        re.compile(rf"\bApache(?:{RELEASE}|(?![\w-]|\s++Tomcat\b))", re.IGNORECASE),
    ),
    ("x-powered-by", "php", _PHP),
    ("server", "php", _PHP),
    ("server", "python", re.compile(rf"\bC?Python{RELEASE}", re.IGNORECASE)),
    ("x-powered-by", "express", re.compile(rf"\bExpress(?:{RELEASE}|(?![\w-]))", re.IGNORECASE)),
)
_GENERATOR_RULES = (
    ("wordpress", re.compile(rf"^WordPress(?:\s+{VERSION})?$", re.IGNORECASE)),
    ("drupal", re.compile(rf"^Drupal(?:\s+{VERSION})?(?:\s*\([^)]*\))?$", re.IGNORECASE)),
)
# The folder of a CDN and "@" only give an exact version with its three numbers: "/jquery/1.7/" and
# "jquery@3" are the last release of a branch. In the name of a file, "jquery-1.7.js" is exact.
_FOLDER = r"[0-9]++\.[0-9]++\.[0-9]++"
_JQUERY_SOURCE = re.compile(
    r"(?:^|/)(?:"
    rf"(?:jquery[/@](?P<folder>{_FOLDER})/(?:dist/)?)?"
    rf"jquery(?:[-.](?P<file>{NUMBERS}))?(?:\.slim)?(?:\.min)?\.js"
    rf"|jquery@(?:(?P<package>{_FOLDER})|[^/?#]*+)"  # without a file: the main one of the package
    r")(?=[?#]|$)",
    re.IGNORECASE,
)
_SITE_PATHS = (("wordpress", "/wp-content/"), ("drupal", "/sites/default/files/"))


class FingerprintEngine:
    def detect(self, observations: Iterable[ReconObservation]) -> tuple[Component, ...]:
        """The technologies of the site, with one component for each version that was found."""
        detections: dict[str, list[Component]] = {}
        for observation in observations:
            found = observation.components
            if found is None:
                found = self.detect_page(observation, parse_html(observation.http.content))
            for detected in found:
                detections.setdefault(detected.name, []).append(detected)
        return tuple(item for matches in detections.values() for item in _by_version(matches))

    def detect_page(
        self,
        observation: ReconObservation,
        html: ObservationHTMLParser,
        limit: TimeLimit | None = None,
    ) -> tuple[Component, ...]:
        """What one page shows. The caller reads the page, so that it is read only once.

        If the time runs out, what was already found is kept and ``limit.complete`` is false.
        """
        http = observation.http
        limit = limit or TimeLimit()
        assets = _read_addresses(http.url, html, limit)
        found = PageComponents(http.url)
        for header, name, pattern in _HEADER_RULES:
            for value in http.header_values(header):
                for release in pattern.finditer(value):
                    found.add(name, release.group(1), f"header:{header}", release.group(0))

        for generator in limit.each(dict.fromkeys(html.generators)):
            for name, pattern in _GENERATOR_RULES:
                match = pattern.fullmatch(generator.strip())
                if match:
                    found.add(name, match.group(1), "html:meta-generator", generator.strip())

        found.take("jquery", assets)
        if any(cookie.name.lower() == "phpsessid" for cookie in observation.cookies):
            found.add("php", None, "cookie:name", "PHPSESSID", Confidence.POSSIBLE)
        for name, _ in _SITE_PATHS:
            found.take(name, assets)
        detect_extended(observation, html, found, assets, limit)
        return tuple(found)


def _read_addresses(page_url: str, html: ObservationHTMLParser, limit: TimeLimit) -> PageComponents:
    """What the addresses of a page show. Each one is examined once, for all the rules."""
    found = PageComponents(page_url)
    site = Site(page_url)
    scripts = dict.fromkeys(html.script_sources)
    sheets = dict.fromkeys(html.link_hrefs)
    for source in limit.each(scripts | sheets | dict.fromkeys(html.image_sources)):
        if len(source) > MAX_ADDRESS_LENGTH:
            continue
        address = Address(source, site)
        if source in scripts:
            match = _JQUERY_SOURCE.search(source)
            if match and address.resolved is not None:
                version = _jquery_version(match, address.resolved)
                found.add("jquery", version, "html:script-src", address.resolved)
        # Chemins d'assets : uniquement dans des URL de ressources du site, jamais dans le texte
        # visible. L'image d'un autre site ne dit rien de celui-ci.
        for name, path in _SITE_PATHS:
            if path in source and not found.has_unknown_version(name) and path in address.site_path:
                found.add(name, None, "html:asset-path", path, Confidence.POSSIBLE)
        if source in scripts or source in sheets:
            detect_address(address, found)
    return found


def _jquery_version(match: re.Match[str], address: str) -> str | None:
    """The version in the name of the file, else in its folder, else the one that WordPress adds."""
    version: str | None = match["file"] or match["folder"] or match["package"]
    if version is None:
        bundled = WORDPRESS_JQUERY.match(address)
        version = bundled[2] if bundled else None
    return version


def _by_version(matches: list[Component]) -> Iterator[Component]:
    """One component for each version. A proof without a version joins the first one, if any."""
    first = next((match.version for match in matches if match.version is not None), None)
    versions: dict[str | None, list[Component]] = {}
    for match in matches:
        versions.setdefault(match.version or first, []).append(match)
    for version, same in versions.items():
        probable = any(match.confidence == Confidence.PROBABLE for match in same)
        yield Component(
            name=same[0].name,
            version=version,
            evidence=tuple(dict.fromkeys(item for match in same for item in match.evidence)),
            confidence=Confidence.PROBABLE if probable else Confidence.POSSIBLE,
        )
