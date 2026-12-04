import json
from pathlib import Path

import pytest

from patchwork.fingerprint.engine import FingerprintEngine
from patchwork.models import (
    Confidence,
    CookieObservation,
    HttpObservation,
    ReconObservation,
)

FIXTURES = Path(__file__).parent.parent / "fixtures" / "http"
EXPECTED_VERSIONS = {
    "nginx": "1.18.0",
    "apache": "2.4.49",
    "php": "8.1.2",
    "python": "3.10.12",
    "express": None,
    "wordpress": "6.4.2",
    "drupal": "10.1.2",
    "jquery": "3.6.0",
}


def observation_for(technology: str, kind: str) -> ReconObservation:
    fixture = json.loads((FIXTURES / f"{technology}-{kind}.json").read_text(encoding="utf-8"))
    return ReconObservation(
        http=HttpObservation(
            url="https://lab.test/",
            status_code=200,
            headers=tuple((name.lower(), value) for name, value in fixture["headers"].items()),
            content=fixture["content"].encode(),
            redirect_urls=(),
            tls=None,
        ),
        cookies=(),
    )


@pytest.mark.parametrize("technology", EXPECTED_VERSIONS)
def test_positive_fixture_detects_the_expected_component(technology: str) -> None:
    components = FingerprintEngine().detect([observation_for(technology, "positive")])

    assert len(components) == 1
    assert components[0].name == technology
    assert components[0].version == EXPECTED_VERSIONS[technology]
    assert components[0].confidence == Confidence.PROBABLE
    assert components[0].evidence


@pytest.mark.parametrize("technology", EXPECTED_VERSIONS)
def test_negative_fixture_does_not_detect_the_component(technology: str) -> None:
    components = FingerprintEngine().detect([observation_for(technology, "negative")])
    assert all(component.name != technology for component in components)


def test_indirect_evidence_is_possible_and_does_not_duplicate_direct_detection() -> None:
    observation = observation_for("php", "positive")
    observation_with_cookie = ReconObservation(
        http=observation.http,
        cookies=(
            CookieObservation(
                name="PHPSESSID",
                source_url="https://lab.test/",
                domain=None,
                path="/",
                secure=True,
                http_only=True,
                same_site="lax",
            ),
        ),
    )

    components = FingerprintEngine().detect([observation_with_cookie, observation_with_cookie])

    assert len(components) == 1
    assert components[0].version == "8.1.2"
    assert components[0].confidence == Confidence.PROBABLE
    assert {evidence.source for evidence in components[0].evidence} == {
        "header:x-powered-by",
        "cookie:name",
    }


def test_wordpress_asset_path_alone_is_only_possible() -> None:
    observation = observation_for("wordpress", "negative")
    http = observation.http
    indirect = ReconObservation(
        http=HttpObservation(
            url=http.url,
            status_code=http.status_code,
            headers=http.headers,
            content=b'<img src="/wp-content/uploads/lab.png">',
            redirect_urls=(),
            tls=None,
        ),
        cookies=(),
    )

    component = FingerprintEngine().detect([indirect])[0]

    assert component.name == "wordpress"
    assert component.version is None
    assert component.confidence == Confidence.POSSIBLE


def test_empty_observations_return_no_components() -> None:
    assert FingerprintEngine().detect([]) == ()


EXTENDED_FIXTURES = json.loads((FIXTURES / "extended-signatures.json").read_text(encoding="utf-8"))


def extended_observation(fixture: dict, kind: str) -> ReconObservation:
    sample = fixture[kind]
    cookies = tuple(
        CookieObservation(
            name=name,
            source_url="https://lab.test/",
            domain=None,
            path="/",
            secure=True,
            http_only=True,
            same_site="lax",
        )
        for name in sample.get("cookies", [])
    )
    return ReconObservation(
        http=HttpObservation(
            url="https://lab.test/",
            status_code=200,
            headers=tuple(
                (name.lower(), value) for name, value in sample.get("headers", {}).items()
            ),
            content=sample.get("content", "").encode(),
            redirect_urls=(),
            tls=None,
        ),
        cookies=cookies,
    )


@pytest.mark.parametrize("fixture", EXTENDED_FIXTURES, ids=lambda item: item["name"])
def test_extended_positive_fixture(fixture: dict) -> None:
    components = FingerprintEngine().detect([extended_observation(fixture, "positive")])
    component = next(item for item in components if item.name == fixture["name"])

    assert component.version == fixture["version"]
    assert component.evidence


@pytest.mark.parametrize("fixture", EXTENDED_FIXTURES, ids=lambda item: item["name"])
def test_extended_negative_fixture(fixture: dict) -> None:
    components = FingerprintEngine().detect([extended_observation(fixture, "negative")])

    assert all(component.name != fixture["name"] for component in components)


def test_exactly_one_hundred_technologies_have_positive_and_negative_fixtures() -> None:
    names = set(EXPECTED_VERSIONS) | {fixture["name"] for fixture in EXTENDED_FIXTURES}

    assert len(EXTENDED_FIXTURES) == 92
    assert len(names) == 100
    assert all({"positive", "negative"} <= fixture.keys() for fixture in EXTENDED_FIXTURES)
