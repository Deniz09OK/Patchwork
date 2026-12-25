"""Rules shared by the detectors for the values that the target chooses."""

from collections.abc import Iterable
from urllib.parse import urljoin

from patchwork.models import Component, Confidence, Evidence

#: Real versions are far shorter. A longer one is unknown and never cut: a cut version would be
#: another version, with CVEs that do not concern the target.
MAX_VERSION_LENGTH = 64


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


def readable_urls(page_url: str, urls: Iterable[str]) -> tuple[str, ...]:
    """The addresses that can be resolved. The others, such as ``http://[``, load nothing."""
    return tuple(url for url in urls if _is_readable(page_url, url))


def _is_readable(page_url: str, url: str) -> bool:
    try:
        urljoin(page_url, url)
    except ValueError:
        return False
    return True
