import re
from collections.abc import Iterable
from urllib.parse import urljoin

from patchwork.fingerprint.common import component, first_proofs, is_readable
from patchwork.fingerprint.extended import detect_extended
from patchwork.models import Component, Confidence, Evidence, ReconObservation
from patchwork.recon.html_parser import ObservationHTMLParser, parse_html

_VERSION = r"([0-9]+(?:\.[0-9]+){0,3})"
_HEADER_RULES = (
    ("server", "nginx", re.compile(rf"\bnginx(?:/{_VERSION})?(?![\w-])", re.IGNORECASE)),
    ("server", "apache", re.compile(rf"\bApache(?:/{_VERSION})?(?![\w-])", re.IGNORECASE)),
    ("x-powered-by", "php", re.compile(rf"\bPHP/{_VERSION}(?![\w-])", re.IGNORECASE)),
    ("server", "python", re.compile(rf"\bPython/{_VERSION}(?![\w-])", re.IGNORECASE)),
    ("x-powered-by", "express", re.compile(rf"\bExpress(?:/{_VERSION})?(?![\w-])", re.IGNORECASE)),
)
_GENERATOR_RULES = (
    ("wordpress", re.compile(rf"^WordPress(?:\s+{_VERSION})?$", re.IGNORECASE)),
    ("drupal", re.compile(rf"^Drupal(?:\s+{_VERSION})?(?:\s*\([^)]*\))?$", re.IGNORECASE)),
)
_JQUERY_SOURCE = re.compile(
    rf"(?:^|/)jquery(?:[-\.]{_VERSION})?(?:\.min)?\.js(?=[?#]|$)",
    re.IGNORECASE,
)


class FingerprintEngine:
    def detect(self, observations: Iterable[ReconObservation]) -> tuple[Component, ...]:
        detections: dict[str, list[Component]] = {}
        for observation in observations:
            found = observation.components
            if found is None:
                found = self.detect_page(observation, parse_html(observation.http.content))
            for detected in found:
                detections.setdefault(detected.name, []).append(detected)

        components: list[Component] = []
        for name, matches in detections.items():
            evidence = tuple(dict.fromkeys(item for match in matches for item in match.evidence))
            confidence = (
                Confidence.PROBABLE
                if any(match.confidence == Confidence.PROBABLE for match in matches)
                else Confidence.POSSIBLE
            )
            version = next((match.version for match in matches if match.version is not None), None)
            components.append(
                Component(name=name, version=version, evidence=evidence, confidence=confidence)
            )
        return tuple(components)

    def detect_page(
        self, observation: ReconObservation, html: ObservationHTMLParser
    ) -> tuple[Component, ...]:
        """What one page shows. The caller reads the page, so that it is read only once."""
        http = observation.http
        components: list[Component] = []
        for header, name, pattern in _HEADER_RULES:
            for value in http.header_values(header):
                match = pattern.search(value)
                if match:
                    components.append(
                        component(
                            name,
                            match.group(1),
                            Evidence(http.url, f"header:{header}", match.group(0)),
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
                components.append(
                    component(
                        "jquery",
                        match.group(1),
                        Evidence(http.url, "html:script-src", urljoin(http.url, source)),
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
        # Chemins d'assets : uniquement dans des URL de ressources, jamais dans le texte visible.
        asset_urls = (*html.script_sources, *html.link_hrefs, *html.image_sources)
        if any("/wp-content/" in url and is_readable(http.url, url) for url in asset_urls):
            components.append(
                component(
                    "wordpress",
                    None,
                    Evidence(http.url, "html:asset-path", "/wp-content/"),
                    Confidence.POSSIBLE,
                )
            )
        if any("/sites/default/files/" in url and is_readable(http.url, url) for url in asset_urls):
            components.append(
                component(
                    "drupal",
                    None,
                    Evidence(http.url, "html:asset-path", "/sites/default/files/"),
                    Confidence.POSSIBLE,
                )
            )
        components.extend(detect_extended(observation, html))
        return first_proofs(components)
