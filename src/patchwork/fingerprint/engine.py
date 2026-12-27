import re
from collections.abc import Iterable, Iterator
from urllib.parse import urljoin

from patchwork.fingerprint.common import (
    NUMBERS,
    RELEASE,
    VERSION,
    WORDPRESS_JQUERY,
    component,
    first_proofs,
    is_readable,
    site_path,
)
from patchwork.fingerprint.extended import detect_extended
from patchwork.models import Component, Confidence, Evidence, ReconObservation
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
        self, observation: ReconObservation, html: ObservationHTMLParser
    ) -> tuple[Component, ...]:
        """What one page shows. The caller reads the page, so that it is read only once."""
        http = observation.http
        components: list[Component] = []
        for header, name, pattern in _HEADER_RULES:
            for value in http.header_values(header):
                for release in pattern.finditer(value):
                    components.append(
                        component(
                            name,
                            release.group(1),
                            Evidence(http.url, f"header:{header}", release.group(0)),
                        )
                    )

        for generator in html.generators:
            for name, pattern in _GENERATOR_RULES:
                match = pattern.fullmatch(generator.strip())
                if match:
                    components.append(
                        component(
                            name,
                            match.group(1),
                            Evidence(http.url, "html:meta-generator", generator.strip()),
                        )
                    )

        for source in html.script_sources:
            match = _JQUERY_SOURCE.search(source)
            if match and is_readable(http.url, source):
                address = urljoin(http.url, source)
                components.append(
                    component(
                        "jquery",
                        _jquery_version(match, address),
                        Evidence(http.url, "html:script-src", address),
                    )
                )

        if any(cookie.name.lower() == "phpsessid" for cookie in observation.cookies):
            components.append(
                component(
                    "php",
                    None,
                    Evidence(http.url, "cookie:name", "PHPSESSID"),
                    Confidence.POSSIBLE,
                )
            )
        # Chemins d'assets : uniquement dans des URL de ressources du site, jamais dans le texte
        # visible. L'image d'un autre site ne dit rien de celui-ci.
        asset_urls = (*html.script_sources, *html.link_hrefs, *html.image_sources)
        for name, path in (("wordpress", "/wp-content/"), ("drupal", "/sites/default/files/")):
            if any(path in url and path in site_path(http.url, url) for url in asset_urls):
                components.append(
                    component(
                        name,
                        None,
                        Evidence(http.url, "html:asset-path", path),
                        Confidence.POSSIBLE,
                    )
                )
        components.extend(detect_extended(observation, html))
        return first_proofs(components)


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
