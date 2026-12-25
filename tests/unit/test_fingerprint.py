import json
import time
from dataclasses import replace
from pathlib import Path

import pytest

from patchwork.fingerprint.engine import FingerprintEngine
from patchwork.models import (
    Component,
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


# --- Signatures structurelles : jamais de détection par simple mention dans le texte ---------


def page(content: str) -> ReconObservation:
    return extended_observation({"sample": {"content": content}}, "sample")


def detected_names(content: str) -> set[str]:
    return {component.name for component in FingerprintEngine().detect([page(content)])}


@pytest.mark.parametrize(
    "content",
    [
        "<p>I love Ghost stories and Moodle exams</p>",
        "<p>Read about Joomla! vs MediaWiki</p>",
        "<p>Ghost 5.79.0 est sorti, Moodle 4.3.3 aussi, TYPO3 12.4.10 et Contao 5.2.7</p>",
        "<title>Migrer de Joomla! 4.4.2 vers WordPress</title>",
        '<meta name="description" content="Ghost 5.79.0 vs MediaWiki 1.41.0 vs PrestaShop 8.1.3">',
        '<meta name="keywords" content="Craft CMS 4.7.1, Concrete CMS 9.2.4, Squarespace 7.1">',
        "<h1>Bootstrap 5.3.2 et jquery-ui-1.13.2.min.js : guide</h1>",
        '<a href="/telechargements/bootstrap-5.3.2.min.js">bootstrap</a>',
        "<script>var exemple = '<script src=\"/js/vue-3.4.15.min.js\">';</script>",
        '<!-- <script src="/js/react-18.2.0.min.js"></script> -->',
        "<p>Voir /wp-content/plugins/elementor/ et /bitrix/js/main.js dans la doc</p>",
        "<p>Les fichiers sont dans /wp-content/uploads/ et /sites/default/files/</p>",
        "<p>cdn.shopify.com static.wixstatic.com data-wf-site=abc</p>",
        '<div data-wf-site="abc">Webflow</div>',
        "<p>polyfill.io/v3/polyfill.min.js et /ScriptResource.axd?d=abc</p>",
    ],
)
def test_text_mentions_do_not_detect_a_technology(content: str) -> None:
    assert detected_names(content) == set()


def test_structural_signatures_still_detect_the_real_component_among_prose() -> None:
    content = (
        '<html data-wf-site="abc"><head><meta name="generator" content="Ghost 5.79.0">'
        '<link rel="stylesheet" href="/css/bootstrap-5.3.2.min.css">'
        '<script src="/js/vue-3.4.15.min.js"></script></head>'
        "<body><p>Aujourd'hui : Joomla! vs MediaWiki, et mes souvenirs de Moodle.</p></body></html>"
    )

    components = {
        component.name: component for component in FingerprintEngine().detect([page(content)])
    }

    assert set(components) == {"ghost", "bootstrap", "vuejs", "webflow"}
    assert components["ghost"].version == "5.79.0"
    assert components["bootstrap"].version == "5.3.2"
    assert components["vuejs"].version == "3.4.15"
    assert components["ghost"].evidence[0].source == "html:meta-generator"
    assert components["bootstrap"].evidence[0].source == "html:asset-url"


def test_generator_signature_must_start_the_meta_value() -> None:
    assert detected_names('<meta name="generator" content="Powered by Ghost 5.79.0">') == set()
    assert detected_names('<meta name="generator" content="Ghost 5.79.0">') == {"ghost"}
    assert detected_names('<meta name="generator" content="GhostTest 5.79.0">') == set()


def test_html_attribute_signature_only_applies_to_the_html_element() -> None:
    assert detected_names('<html data-wf-site="abc"></html>') == {"webflow"}
    assert detected_names('<html><body><div data-wf-site="abc"></div></body></html>') == set()


def test_wordpress_and_drupal_asset_paths_are_detected_only_in_resource_urls() -> None:
    components = FingerprintEngine().detect(
        [
            page(
                '<img src="/wp-content/uploads/a.png">'
                '<link rel="stylesheet" href="/sites/default/files/css/site.css">'
            )
        ]
    )

    assert {component.name: component.confidence for component in components} == {
        "wordpress": Confidence.POSSIBLE,
        "drupal": Confidence.POSSIBLE,
    }


# --- A value that cannot be read is ignored, the rest of the page is still analyzed ----------


UNREADABLE_ADDRESSES = ["http://[", "//[", "http://[::1", "http://\u2100.test"]
ASSET_TAGS = ['<script src="{}"></script>', '<link href="{}">', '<img src="{}">']


@pytest.mark.parametrize("tag", ASSET_TAGS)
@pytest.mark.parametrize("address", UNREADABLE_ADDRESSES)
def test_an_unreadable_address_is_ignored_by_every_detector(address: str, tag: str) -> None:
    paths = (
        "/jquery-1.2.3.js",
        "/bootstrap-1.2.3.min.css",
        "/wp-content/a.js",
        "/sites/default/files/a.png",
    )
    broken = "".join(tag.format(address + path) for path in paths)

    components = FingerprintEngine().detect(
        [
            page(
                f'{broken}<script src="/jquery-3.6.0.min.js"></script>'
                f'<link href="/bootstrap-4.5.2.min.css">{broken}'
            )
        ]
    )

    assert {item.name: item.version for item in components} == {
        "jquery": "3.6.0",
        "bootstrap": "4.5.2",
    }


VERSION_PLACES = {
    "nginx": {"headers": {"Server": "nginx/{}"}},
    "php": {"headers": {"X-Powered-By": "PHP/{}"}},
    "iis": {"headers": {"Server": "Microsoft-IIS/{}"}},
    "jenkins": {"headers": {"X-Jenkins": "{}"}},
    "jquery": {"content": '<script src="/jquery-{}.min.js"></script>'},
    "bootstrap": {"content": '<link href="/bootstrap-{}.min.css">'},
    "wordpress": {"content": '<meta name="generator" content="WordPress {}">'},
    "joomla": {"content": '<meta name="generator" content="Joomla! {}">'},
}
VERSIONS = {
    "ordinary": ("1.18.0", "1.18.0"),
    "64 characters": ("1." + "9" * 62, "1." + "9" * 62),
    "65 characters": ("1." + "9" * 63, None),
    "thousands of digits": ("9" * 5000, None),
}


@pytest.mark.parametrize(("version", "expected"), VERSIONS.values(), ids=VERSIONS)
@pytest.mark.parametrize("name", VERSION_PLACES)
def test_a_version_too_long_to_be_real_is_unknown_and_never_cut(
    name: str, version: str, expected: str | None
) -> None:
    place = VERSION_PLACES[name]
    sample = {
        "headers": {key: text.format(version) for key, text in place.get("headers", {}).items()},
        "content": place.get("content", "").format(version),
    }

    components = FingerprintEngine().detect([extended_observation({"sample": sample}, "sample")])

    assert [(item.name, item.version) for item in components] == [(name, expected)]


# --- The work and the size of the result stay bounded ---


def test_a_page_that_the_crawler_has_analyzed_is_not_read_again(monkeypatch) -> None:
    def read(content: bytes) -> None:
        raise AssertionError("this page is already analyzed")

    found = Component("nginx", "1.18.0", (), Confidence.PROBABLE)
    monkeypatch.setattr("patchwork.fingerprint.engine.parse_html", read)

    components = FingerprintEngine().detect([replace(page("<p>"), components=(found,))])

    assert components == (found,)


def test_the_proofs_of_one_technology_on_one_page_are_limited() -> None:
    same = '<script src="/jquery-3.0.0.js"></script>' * 50
    versions = "".join(f'<script src="/jquery-3.{n}.0.js"></script>' for n in range(50))
    unknown = "".join(f'<script src="/{n}/jquery.js"></script>' for n in range(50))
    generators = "".join(f'<meta name="generator" content="WordPress 6.{n}">' for n in range(50))

    components = FingerprintEngine().detect([page(same + versions + unknown + generators)])

    assert {item.name: (item.version, len(item.evidence)) for item in components} == {
        "jquery": ("3.0.0", 20),  # 10 with a version, 10 without one
        "wordpress": ("6.0", 10),
    }


def test_the_proofs_without_a_version_never_hide_a_version() -> None:
    unknown = "".join(f'<script src="/{number}/jquery.js"></script>' for number in range(50))

    (jquery,) = FingerprintEngine().detect(
        [page(f'{unknown}<script src="/jquery-3.6.0.js"></script>')]
    )

    assert (jquery.version, len(jquery.evidence)) == ("3.6.0", 11)


def test_the_same_technology_on_other_pages_keeps_its_proofs() -> None:
    observation = page('<script src="/jquery-3.6.0.js"></script>')
    pages = [
        replace(observation, http=replace(observation.http, url=f"https://lab.test/{number}"))
        for number in range(12)
    ]

    (jquery,) = FingerprintEngine().detect(pages)

    assert len(jquery.evidence) == 12


REPEATED = {
    "library": ("/jquery.js?", "\nx", {"jquery"}),
    "folder": ("/web/static/src/", "", set()),
    "folder with the name at the end": ("/web/static/src/", "odoo.js", {"odoo"}),
}


@pytest.mark.parametrize(("piece", "end", "names"), REPEATED.values(), ids=REPEATED)
def test_a_long_address_is_searched_in_a_short_time(piece: str, end: str, names) -> None:
    address = piece * (100_000 // len(piece)) + end
    observation = page(f'<script src="{address}"></script>')

    began = time.perf_counter()
    components = FingerprintEngine().detect([observation])

    assert {item.name for item in components} == names
    assert time.perf_counter() - began < 5  # a wide margin: well under one second is expected
