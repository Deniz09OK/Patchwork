"""Rules shared by the detectors for the values that the target chooses."""

from collections import Counter
from collections.abc import Iterable
from urllib.parse import urljoin

from patchwork.models import Component, Confidence, Evidence

#: Real versions are far shorter. A longer one is unknown and never cut: a cut version would be
#: another version, with CVEs that do not concern the target.
MAX_VERSION_LENGTH = 64

#: Different proofs kept for one technology on one page: a few are enough, and the size of the
#: reports stays bounded. Those that give a version are counted apart: the others never hide one.
MAX_PROOFS_PER_PAGE = 10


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
    proofs: Counter[tuple[str, bool]] = Counter()
    for found in dict.fromkeys(components):  # a page often loads the same file twice
        kind = (found.name, found.version is None)
        proofs[kind] += 1
        if proofs[kind] <= MAX_PROOFS_PER_PAGE:
            kept.append(found)
    return tuple(kept)


def is_readable(page_url: str, url: str) -> bool:
    """Whether an address can be resolved. Another one, such as ``http://[``, loads nothing."""
    try:
        urljoin(page_url, url)
    except ValueError:
        return False
    return True
