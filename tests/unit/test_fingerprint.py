import encodings.idna
import json
import time
from collections import Counter
from dataclasses import replace
from pathlib import Path
from urllib.parse import urljoin

import pytest

from patchwork.addresses import MAX_ADDRESS_LENGTH
from patchwork.fingerprint.common import ALWAYS_ANALYZED, Address, Site, TimeLimit
from patchwork.fingerprint.engine import FingerprintEngine
from patchwork.fingerprint.extended import _SITE_SOFTWARE
from patchwork.models import (
    Component,
    Confidence,
    CookieObservation,
    Evidence,
    HttpObservation,
    ReconObservation,
)
from patchwork.recon.html_parser import parse_html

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


# --- The version is read whole, and the proof keeps what follows it ---


def answering(*headers: tuple[str, str], content: str = "") -> ReconObservation:
    return extended_observation({"x": {"headers": dict(headers), "content": content}}, "x")


def versions(*observations: ReconObservation) -> list[tuple[str, str | None]]:
    return [(item.name, item.version) for item in FingerprintEngine().detect(observations)]


SUFFIXES = [
    ("Server", "nginx/1.18.0-ubuntu", "nginx", "1.18.0"),
    ("Server", "nginx/1.18.0-6ubuntu14.4 (Ubuntu)", "nginx", "1.18.0"),
    ("Server", "nginx/1.18.0~focal", "nginx", "1.18.0"),
    ("Server", "Apache/2.4.38 (Debian)", "apache", "2.4.38"),
    ("Server", "Apache/2.4.38-3+deb10u3 (Debian) (lab)", "apache", "2.4.38"),
    ("Server", "Apache/2.4.6-97.el7", "apache", "2.4.6"),
    ("Server", "Python/3.8.10-custom", "python", "3.8.10"),
    ("X-Powered-By", "PHP/7.4.3-4ubuntu2", "php", "7.4.3"),
    ("X-Powered-By", "PHP/5.6.40-0+deb8u12", "php", "5.6.40"),
    ("X-Powered-By", "PHP/7.4.3_1", "php", "7.4.3"),
    ("X-Powered-By", "PHP/8.3.0RC1", "php", "8.3.0"),
    ("Server", "gunicorn/20.0.4-1ubuntu", "gunicorn", "20.0.4"),
    ("Server", "Varnish/6.0.8-debian (Debian)", "varnish", "6.0.8"),
    ("X-Powered-By", "Ruby/2.7.0p0", "ruby", "2.7.0"),
    # The letters of OpenSSL belong to the version.
    ("Server", "OpenSSL/1.1.1c", "openssl", "1.1.1c"),
    ("Server", "OpenSSL/1.0.2zh-fips", "openssl", "1.0.2zh"),
    ("Server", "OpenSSL/3.0.0-beta1", "openssl", "3.0.0"),
    ("Server", "OpenSSL/3.0.0beta1", "openssl", "3.0.0"),
    # The number of the update of Java too.
    ("X-Powered-By", "Java/1.8.0_221", "java", "1.8.0_221"),
    ("X-Powered-By", "Java/1.8.0_292-b10", "java", "1.8.0_292"),
    ("X-Powered-By", "Java/17.0.10+7", "java", "17.0.10"),
]


@pytest.mark.parametrize(("header", "value", "name", "version"), SUFFIXES)
def test_a_suffix_does_not_shorten_the_version(header, value, name, version) -> None:
    proof = Evidence("https://lab.test/", f"header:{header.lower()}", value)

    components = FingerprintEngine().detect([answering((header, value))])

    assert components == (Component(name, version, (proof,), Confidence.PROBABLE),)


def test_each_product_of_a_header_has_its_own_proof() -> None:
    server = "Apache/2.4.41 (Win64) OpenSSL/1.1.1c PHP/7.4.3"

    components = FingerprintEngine().detect([answering(("Server", server))])

    assert {item.name: (item.version, item.evidence[0].detail) for item in components} == {
        "apache": ("2.4.41", "Apache/2.4.41 (Win64)"),
        "openssl": ("1.1.1c", "OpenSSL/1.1.1c"),
        "php": ("7.4.3", "PHP/7.4.3"),
    }


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("WSGIServer/0.2 CPython/3.8.10", [("python", "3.8.10")]),
        ("Lab JPython/3.8.10", []),
        ("Apache Tomcat/9.0.50", [("tomcat", "9.0.50")]),
        ("Apache  Tomcat", [("tomcat", None)]),
        ("Apache TomcatTest/9.0.50", [("apache", None)]),
        ("Apache/2.4.49 Tomcat/9.0.50", [("apache", "2.4.49"), ("tomcat", "9.0.50")]),
        ("Apache-Coyote/1.1", []),
        ("Lab PHPFPM/7.4.3", []),
        ("nginx/1.18.0.2.1", [("nginx", None)]),  # more numbers than a version has
        ("nginx/1.18.x", [("nginx", "1.18")]),
    ],
)
def test_the_products_of_the_server_header(value: str, expected: list) -> None:
    assert versions(answering(("Server", value))) == expected


@pytest.mark.parametrize(
    ("generator", "version"),
    [("Joomla! 4.4.2rc1", "4.4.2"), ("Joomla! 4.4.2.1.1", None), ("Joomla! - CMS", None)],
)
def test_a_suffix_does_not_shorten_the_version_of_a_generator(generator, version) -> None:
    content = f'<meta name="generator" content="{generator}">'

    assert versions(page(content)) == [("joomla", version)]


# --- Several versions of one technology: one component for each one ---


def script(*addresses: str) -> str:
    return "".join(f'<script src="{address}"></script>' for address in addresses)


def details(component: Component) -> list[str]:
    return [item.detail.removeprefix("https://lab.test") for item in component.evidence]


@pytest.mark.parametrize("name", ["jquery", "bootstrap"])
@pytest.mark.parametrize("order", [("3.7.1", "1.7.1"), ("1.7.1", "3.7.1")])
def test_each_version_of_a_page_has_its_component_and_its_proofs(name: str, order) -> None:
    first, second = (f"/{name}-{version}.min.js" for version in order)

    components = FingerprintEngine().detect([page(script(first, second, f"/old{second}"))])

    assert [(item.name, item.version, details(item)) for item in components] == [
        (name, order[0], [first]),
        (name, order[1], [second, f"/old{second}"]),
    ]


def test_the_versions_of_one_header_and_of_several_generators_are_all_kept() -> None:
    generators = '<meta name="generator" content="Ghost 5.79.0">' * 2
    generators += '<meta name="generator" content="Ghost 4.1.0">'
    observation = answering(("X-Powered-By", "PHP/7.4.3, PHP/8.1.2"), content=generators)

    assert versions(observation) == [
        ("php", "7.4.3"),
        ("php", "8.1.2"),
        ("ghost", "5.79.0"),
        ("ghost", "4.1.0"),
    ]


def test_a_proof_without_a_version_joins_the_first_version_of_the_site() -> None:
    pages = [
        page('<img src="/wp-content/a.png">' + script("/a/jquery.js")),
        page('<meta name="generator" content="WordPress 6.4.2">' + script("/jquery-3.6.0.js")),
        page('<meta name="generator" content="WordPress 5.4">' + script("/jquery-1.7.js")),
        page(script("/b/jquery.js")),
    ]

    components = FingerprintEngine().detect(pages)

    assert [(item.name, item.version, details(item)) for item in components] == [
        ("jquery", "3.6.0", ["/a/jquery.js", "/jquery-3.6.0.js", "/b/jquery.js"]),
        ("jquery", "1.7", ["/jquery-1.7.js"]),
        ("wordpress", "6.4.2", ["/wp-content/", "WordPress 6.4.2"]),
        ("wordpress", "5.4", ["WordPress 5.4"]),
    ]
    assert {item.confidence for item in components} == {Confidence.PROBABLE}


# --- The version of jQuery in its address ---


CDN = "https://cdn.example"
JQUERY = {
    "/js/jquery-3.4.1.js": "3.4.1",
    "/js/jquery.3.4.1.min.js?v=8f3a": "3.4.1",
    "https://code.jquery.com/jquery-3.4.1.slim.min.js": "3.4.1",
    "https://ajax.aspnetcdn.com/ajax/jQuery/jquery-3.4.1.min.js": "3.4.1",
    "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js": "3.4.1",
    "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.slim.min.js": "3.4.1",
    "https://ajax.googleapis.com/ajax/libs/jquery/3.4.1/jquery.min.js": "3.4.1",
    "https://cdn.jsdelivr.net/npm/jquery@3.4.1/dist/jquery.min.js": "3.4.1",
    "https://cdn.jsdelivr.net/npm/jquery@3.4.1": "3.4.1",
    "https://unpkg.com/jquery@3.4.1/dist/jquery.min.js": "3.4.1",
    "https://cdn.bootcss.com/jquery/3.4.1/jquery.min.js": "3.4.1",
    # The name of the file is exact, even with fewer numbers, and it comes first.
    "/js/jquery-1.7.js": "1.7",
    "/js/jquery-3.js": "3",
    "/jquery/3.4.1/jquery-3.6.0.min.js": "3.6.0",
    # A folder with fewer numbers leads to the last release of a branch.
    "https://ajax.googleapis.com/ajax/libs/jquery/1.7/jquery.min.js": None,
    "https://cdn.jsdelivr.net/npm/jquery@3/dist/jquery.min.js": None,
    "https://cdn.jsdelivr.net/npm/jquery@3.4": None,
    "https://cdn.jsdelivr.net/npm/jquery@4.0.0-beta.2/dist/jquery.min.js": None,
    f"{CDN}/jquery/3.4.1.2/jquery.js": None,
    f"{CDN}/jquery-ui/1.13.2/jquery.js": None,
    # The jQuery of WordPress.
    "/wp-includes/js/jquery/jquery.js?ver=1.12.4-wp": "1.12.4",
    "/wp-includes/js/jquery/jquery.min.js?ver=3.7.1": "3.7.1",
    "wp-includes/js/jquery/jquery.min.js?ver=3.7.1": "3.7.1",
    "/blog/wp-includes/js/jquery/jquery.min.js?a=1&amp;ver=3.7.1&amp;b=2#c": "3.7.1",
    "/wp-includes/js/jquery/jquery.min.js?ver=6.4": None,
    "/wp-includes/js/jquery/jquery.min.js?ver=1766831234": None,
    "/wp-includes/js/jquery/jquery.min.js?ver=3.7.1-other": None,
    "/wp-includes/js/jquery/jquery.min.js?over=3.7.1": None,
    "/wp-includes/js/jquery/jquery.min.js#?ver=3.7.1": None,
    "/js/jquery/jquery.min.js?ver=3.7.1": None,
    "/wp-content/js/jquery/jquery.min.js?ver=3.7.1": None,
}


@pytest.mark.parametrize(("address", "version"), JQUERY.items(), ids=JQUERY)
def test_the_version_of_jquery_in_its_address(address: str, version: str | None) -> None:
    assert ("jquery", version) in versions(page(script(address)))


@pytest.mark.parametrize(
    "address",
    [
        "/wp-includes/js/jquery/jquery-migrate.min.js?ver=3.4.1",
        "/wp-includes/js/jquery/ui/core.min.js?ver=1.13.2",
        "/js/jquery.validate.js",
        "/js/other-jquery.js",
        "https://cdn.jsdelivr.net/npm/jquery-ui@1.13.2/dist/core.min.js",
        "https://cdn.jsdelivr.net/npm/jquery.cookie@1.4.1/jquery.cookie.min.js",
        "/jquery/3.4.1/plugin.js",
    ],
)
def test_a_script_beside_jquery_is_not_jquery(address: str) -> None:
    assert versions(page(script(address))) == []


# --- What another site or an inert element holds is not a proof ---


SAME_SITE = {
    "path": "",
    "same host": "https://www.lab.test",
    "without www": "https://lab.test",
    "subdomain": "https://cdn.lab.test",
    "other port and case": "//LAB.test:8443",
}
OTHER_SITE = {
    "other site": "https://other.test",
    "same end": "https://notlab.test",
    "same beginning": "https://www.lab.test.other.test",
    "site in a path": "https://cdn.other.test/www.lab.test",
    "site in a parameter": "/image?from=https://other.test",
    "embedded data": "data:text/html,https://www.lab.test",
}
SITE_PATHS = {
    "wordpress": '<img src="{}/wp-content/uploads/a.png">',
    "drupal": '<img src="{}/sites/default/files/a.png">',
} | {
    fixture["name"]: fixture["positive"]["content"].replace('="/', '="{}/')
    for fixture in EXTENDED_FIXTURES
    if fixture["name"] in _SITE_SOFTWARE
}


@pytest.mark.parametrize("name", SITE_PATHS)
def test_a_path_only_counts_on_the_site(name: str) -> None:
    def found(origin: str) -> bool:
        observation = page(SITE_PATHS[name].format(origin))
        http = replace(observation.http, url="https://www.lab.test/page")
        return name in dict(versions(replace(observation, http=http)))

    assert len(SITE_PATHS) == 11
    assert {place for place, origin in SAME_SITE.items() if found(origin)} == set(SAME_SITE)
    assert {place for place, origin in OTHER_SITE.items() if found(origin)} == set()


@pytest.mark.parametrize(
    ("page_url", "address", "path"),
    [
        ("https://lab.test/", "https://www.lab.test/a?b#c", "/a"),
        ("https://blog.lab.test/", "https://lab.test/a", ""),  # above, not below
        ("https://xn--cole-9oa.test/", "https://www.\u00e9cole.test/a", "/a"),
        ("https://\u00e9cole.test/", "https://cdn.xn--cole-9oa.test/a", "/a"),
        ("https://www.xn--strae-oqa.test/", "https://stra\u00dfe.test/a", "/a"),
        ("https://xn--zzzz.test/", "https://cdn.xn--zzzz.test/a", "/a"),
        ("https://www.com/", "https://other.com/a", ""),
        ("https://lab.test/", "https://" + "\u00e9" * 100_000 + ".lab.test/a", ""),
        ("https://lab.test/", "https://\u00e9..lab.test/a", ""),
        ("https://lab.test/", "http://[", ""),
        ("http://[", "/a", ""),
    ],
    ids=[
        "www", "parent", "with accents", "without accents", "sharp s", "no other form", "name www",
        "too long", "invalid", "unreadable", "unreadable page",
    ],
)  # fmt: skip
def test_the_path_of_an_address_of_the_site(page_url: str, address: str, path: str) -> None:
    assert Address(address, Site(page_url)).site_path == path


def test_a_library_counts_wherever_it_comes_from() -> None:
    content = script(f"{CDN}/jquery-3.6.0.js", f"{CDN}/bootstrap-4.5.2.js", f"{CDN}/vue.js")

    assert versions(page(content)) == [
        ("jquery", "3.6.0"),
        ("bootstrap", "4.5.2"),
        ("vuejs", None),
    ]


@pytest.mark.parametrize(
    "content",
    [
        "<template>{}</template>",
        "<textarea>{}</textarea>",
        "<template><template></template>{}</template>",
    ],
)
def test_an_inert_element_is_not_a_proof(content: str) -> None:
    inside = script("/jquery-1.7.1.js", "/bootstrap-3.3.7.js") + '<img src="/wp-content/a.png">'
    inside += '<meta name="generator" content="Ghost 5.79.0"><link href="/bootstrap-4.5.2.css">'

    assert versions(page(content.format(inside) + script("/vue-3.4.15.js"))) == [
        ("vuejs", "3.4.15")
    ]


# --- The work and the size of the result stay bounded ---


def test_a_page_that_the_crawler_has_analyzed_is_not_read_again(monkeypatch) -> None:
    def read(content: bytes) -> None:
        raise AssertionError("this page is already analyzed")

    found = Component("nginx", "1.18.0", (), Confidence.PROBABLE)
    monkeypatch.setattr("patchwork.fingerprint.engine.parse_html", read)

    components = FingerprintEngine().detect([replace(page("<p>"), components=(found,))])

    assert components == (found,)


def test_the_proofs_of_one_version_on_one_page_are_limited() -> None:
    same = script(*(f"/{'./' * n}jquery-3.7.1.js" for n in range(50)))  # only one file
    copies = "".join(f'<script src="/{n}/jquery-3.7.1.js"></script>' for n in range(50))
    old = '<script src="/jquery-1.7.1.js"></script>'
    unknown = "".join(f'<script src="/{n}/jquery.js"></script>' for n in range(50))

    components = FingerprintEngine().detect([page(same + copies + unknown + old)])

    assert [(item.version, len(item.evidence)) for item in components] == [
        ("3.7.1", 20),  # 10 with this version, 10 without a version
        ("1.7.1", 1),
    ]


def test_the_proofs_of_all_the_rules_are_counted_together() -> None:
    names = ["WordPress"[:n].lower() + "WordPress"[n:].upper() for n in range(10)]
    generators = "".join(f'<meta name="generator" content="{name}">' for name in names)

    (wordpress,) = FingerprintEngine().detect([page(f'{generators}<img src="/wp-content/a.png">')])

    assert [item.detail for item in wordpress.evidence] == names


def test_the_proofs_without_a_version_never_hide_a_version() -> None:
    unknown = "".join(f'<script src="/{number}/jquery.js"></script>' for number in range(50))

    (jquery,) = FingerprintEngine().detect(
        [page(f'{unknown}<script src="/jquery-3.6.0.js"></script>')]
    )

    assert (jquery.version, len(jquery.evidence)) == ("3.6.0", 11)


def test_a_path_that_never_gives_a_version_is_proved_once_for_each_page() -> None:
    files = [f"/wp-content/plugins/woocommerce/{number}.js" for number in range(5)]

    components = FingerprintEngine().detect([page(script(*files))])

    assert {item.name: details(item) for item in components} == {
        "wordpress": ["/wp-content/"],
        "woocommerce": files[:1],
    }


def test_only_the_name_of_the_page_is_converted(monkeypatch) -> None:
    converted = []
    original = encodings.idna.nameprep

    def nameprep(name: str) -> str:
        converted.append(name)
        return original(name)

    monkeypatch.setattr("encodings.idna.nameprep", nameprep)
    images = "".join(f'<img src="https://\u00e9{n}.test/wp-content/a.png">' for n in range(20))
    observation = page(images + '<img src="https://xn--cole-9oa.test/wp-content/a.png">')
    http = replace(observation.http, url="https://\u00e9cole.test/")

    assert versions(replace(observation, http=http)) == [("wordpress", None)]
    assert converted == ["\u00e9cole"]


def test_an_address_is_resolved_once_for_all_the_rules(monkeypatch) -> None:
    resolved = []

    def join(page_url: str, address: str) -> str:
        resolved.append(address)
        return urljoin(page_url, address)

    monkeypatch.setattr("patchwork.fingerprint.common.urljoin", join)
    several = (
        "https://other.test/wp-content/plugins/woocommerce/bitrix/js/jquery.js/vue.js/react.js"
    )
    elements = f'{script(several, "/jquery.js")}<link href="{several}"><img src="{several}">'

    assert versions(page(elements * 2 + '<img src="/a.png">')) == [
        ("jquery", None),
        ("react", None),
        ("vuejs", None),
    ]
    assert resolved == [several, "/jquery.js"]  # nothing recognizes the third address


@pytest.mark.parametrize(
    ("element", "path", "found"),
    [
        ('<script src="{}"></script>', "/jquery-3.6.0.js?", ("jquery", "3.6.0")),
        ('<link href="{}">', "/bootstrap-4.5.2.css?", ("bootstrap", "4.5.2")),
        ('<img src="{}">', "/wp-content/a.png?", ("wordpress", None)),
    ],
    ids=["script", "style sheet", "image"],
)
def test_an_address_that_is_too_long_is_not_analyzed(monkeypatch, element, path, found) -> None:
    examined = []

    def address(source: str, site: Site) -> Address:
        examined.append(source)
        return Address(source, site)

    monkeypatch.setattr("patchwork.fingerprint.engine.Address", address)
    origin = "https://lab.test"
    longest = origin + path + "a" * (MAX_ADDRESS_LENGTH - len(origin + path))
    relative = longest.removeprefix(origin)

    assert versions(page(element.format(longest))) == [found]
    assert versions(page(element.format(relative))) == [found]
    assert versions(page(element.format(relative + "a"))) == []  # too long with the origin
    assert versions(page(element.format(longest + "a"))) == []
    assert examined == [longest, relative, relative + "a"]


@pytest.mark.parametrize(
    "address",
    ["/" + "a/../" * 1600 + "jquery-3.6.0.js", "//" + "\u00e9" * 254 + "/jquery-3.6.0.js"],
    ids=["address", "name of the host"],
)
def test_an_address_that_is_too_long_is_not_resolved(monkeypatch, address: str) -> None:
    monkeypatch.delattr("patchwork.fingerprint.common.urljoin")

    assert Address(address, Site("https://lab.test/")).resolved is None


@pytest.mark.parametrize(
    ("addresses", "created"),
    [
        ([f"/{n}/bootstrap-4.5.2.js" for n in range(500)], {"4.5.2": 10}),
        ([f"/{n}/bootstrap.js" for n in range(500)], {None: 10}),
        ([f"/bootstrap-1.{n}.0.js" for n in range(500)], {f"1.{n}.0": 1 for n in range(11)}),
    ],
    ids=["same version", "without a version", "other versions"],
)
def test_a_component_is_not_created_beyond_the_limits(monkeypatch, addresses, created) -> None:
    components = []

    def create(name: str, version: str | None, *others) -> Component:
        components.append(version)
        return Component(name, version, *others)

    monkeypatch.setattr("patchwork.fingerprint.common.Component", create)

    versions(page(script(*addresses)))

    assert Counter(components) == created


def test_another_version_is_found_after_thousands_of_addresses() -> None:
    same = script(*(f"/{n}/{name}.js" for n in range(1500) for name in ("vue-3.4.15", "vue")))

    components = FingerprintEngine().detect([page(same + script("/vue-2.7.16.js"))])

    assert [(item.version, len(item.evidence)) for item in components] == [
        ("3.4.15", 20),
        ("2.7.16", 1),
    ]


ELEMENTS = {
    "script": ('<script src="/{}.js"></script>', '<script src="/jquery-3.6.0.js"></script>'),
    "style sheet": ('<link href="/{}.css">', '<link href="/bootstrap-4.5.2.css">'),
    "image": ('<img src="/{}.png">', '<img src="/wp-content/a.png">'),
    "generator": (
        '<meta name="generator" content="{}">',
        '<meta name="generator" content="Drupal">',
    ),
    "other generator": (
        '<meta name="generator" content="{}">',
        '<meta name="generator" content="Ghost">',
    ),
}


@pytest.mark.parametrize(("ordinary", "proof"), ELEMENTS.values(), ids=ELEMENTS)
def test_only_the_first_elements_are_analyzed_when_the_time_is_exceeded(ordinary, proof) -> None:
    def exceeded() -> None:
        raise TimeoutError

    def analyze(before: int) -> tuple[int, bool]:
        content = "".join(ordinary.format(number) for number in range(before)) + proof
        limit = TimeLimit(exceeded)
        html = parse_html(content.encode())
        return len(FingerprintEngine().detect_page(page(content), html, limit)), limit.complete

    assert analyze(ALWAYS_ANALYZED - 1) == (1, True)
    assert analyze(ALWAYS_ANALYZED) == (0, False)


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
def test_a_long_address_is_searched_in_a_short_time(monkeypatch, piece, end, names) -> None:
    # Without the limit of length: the expressions must be fast by themselves.
    monkeypatch.setattr("patchwork.addresses.MAX_ADDRESS_LENGTH", 200_000)
    monkeypatch.setattr("patchwork.fingerprint.engine.MAX_ADDRESS_LENGTH", 200_000)
    address = piece * (100_000 // len(piece)) + end
    observation = page(f'<script src="{address}"></script>')

    began = time.perf_counter()
    components = FingerprintEngine().detect([observation])

    assert {item.name for item in components} == names
    assert time.perf_counter() - began < 5  # a wide margin: well under one second is expected
