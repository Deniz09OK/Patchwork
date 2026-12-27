import re

from patchwork.fingerprint.common import (
    NUMBERS,
    RELEASE,
    SUFFIX,
    VERSION,
    component,
    is_readable,
    site_path,
)
from patchwork.models import Component, Confidence, Evidence, ReconObservation
from patchwork.recon.html_parser import ObservationHTMLParser

_HEADER_RULES = (
    ("cloudflare", "server", "cloudflare"),
    ("litespeed", "server", "LiteSpeed"),
    ("nodejs", "x-powered-by", "Node.js"),
    ("iis", "server", "Microsoft-IIS"),
    ("caddy", "server", "Caddy"),
    ("envoy", "server", "envoy"),
    ("kestrel", "server", "Kestrel"),
    ("tomcat", "x-powered-by", "Tomcat"),
    ("tomcat", "server", "Tomcat"),
    ("jetty", "server", "Jetty"),
    ("wildfly", "server", "WildFly"),
    ("gunicorn", "server", "gunicorn"),
    ("uvicorn", "server", "uvicorn"),
    ("haproxy", "server", "HAProxy"),
    ("traefik", "server", "Traefik"),
    ("ruby", "x-powered-by", "Ruby"),
    ("java", "x-powered-by", "Java"),
    ("scala", "x-powered-by", "Scala"),
    ("aspnet", "x-powered-by", "ASP.NET"),
    ("coldfusion", "x-powered-by", "ColdFusion"),
    ("perl", "x-powered-by", "Perl"),
    ("go", "x-powered-by", "Go"),
    ("laravel", "x-powered-by", "Laravel"),
    ("symfony", "x-powered-by", "Symfony"),
    ("django", "x-powered-by", "Django"),
    ("flask", "x-powered-by", "Flask"),
    ("fastapi", "x-powered-by", "FastAPI"),
    ("spring-boot", "x-powered-by", "Spring Boot"),
    ("rails", "x-powered-by", "Ruby on Rails"),
    ("aspnet-core", "x-powered-by", "ASP.NET Core"),
    ("nestjs", "x-powered-by", "NestJS"),
    ("nextjs", "x-powered-by", "Next.js"),
    ("nuxt", "x-powered-by", "Nuxt"),
    ("codeigniter", "x-powered-by", "CodeIgniter"),
    ("struts", "x-powered-by", "Struts"),
    ("varnish", "server", "Varnish"),
    ("openssl", "server", "OpenSSL"),
)
# The letters of OpenSSL are a part of its version: 1.1.1c is the third fix of 1.1.1.
_OPENSSL_RELEASE = rf"/({NUMBERS}(?:[a-z]{{1,2}}+(?![a-z0-9]))?+){SUFFIX}"
_COMPILED_HEADERS = tuple(
    (
        name,
        header,
        re.compile(
            rf"(?<![\w.-]){re.escape(token)}"
            rf"(?:{_OPENSSL_RELEASE if name == 'openssl' else RELEASE}|(?![\w.-]))",
            re.I,
        ),
    )
    for name, header, token in _HEADER_RULES
)
_VERSION_HEADERS = (("jenkins", "x-jenkins"), ("kibana", "x-kbn-version"))
_PRESENT_HEADERS = (
    ("cloudfront", "x-amz-cf-id"),
    ("gitlab", "x-gitlab-meta"),
    ("grafana", "x-grafana-org-id"),
    ("elasticsearch", "x-elastic-product"),
    ("confluence", "x-confluence-request-time"),
    ("jira", "x-ausername"),
    ("modsecurity", "x-mod-security-message"),
)
# Les signatures ne s'appliquent qu'à des éléments structurels du document (URL de script ou de
# feuille de style, balise meta generator, attribut de la balise html), jamais au texte visible :
# une page qui parle de « Ghost » ou de « Joomla! » ne les utilise pas pour autant.
_ASSET_RULES = (
    ("jquery-ui", rf"(?:^|/)jquery-ui(?:-{VERSION})?(?:\.min)?\.js"),
    ("bootstrap", rf"(?:^|/)bootstrap(?:-{VERSION})?(?:\.min)?\.(?:js|css)"),
    ("underscore", rf"(?:^|/)underscore(?:-{VERSION})?(?:-min|\.min)?\.js"),
    ("react", rf"(?:^|/)react(?:-{VERSION})?(?:\.production)?(?:\.min)?\.js"),
    ("lodash", rf"(?:^|/)lodash(?:-{VERSION})?(?:\.min)?\.js"),
    ("modernizr", rf"(?:^|/)modernizr(?:-{VERSION})?(?:\.min)?\.js"),
    ("popper", rf"(?:^|/)popper(?:-{VERSION})?(?:\.min)?\.js"),
    ("momentjs", rf"(?:^|/)moment(?:-{VERSION})?(?:\.min)?\.js"),
    ("gsap", rf"(?:^|/)gsap(?:-{VERSION})?(?:\.min)?\.js"),
    ("backbone", rf"(?:^|/)backbone(?:-{VERSION})?(?:\.min)?\.js"),
    ("vuejs", rf"(?:^|/)vue(?:-{VERSION})?(?:\.min)?\.js"),
    ("angular", rf"(?:^|/)angular(?:-{VERSION})?(?:\.min)?\.js"),
    ("angularjs", rf"(?:^|/)angularjs(?:-{VERSION})?(?:\.min)?\.js"),
    ("requirejs", rf"(?:^|/)require(?:-{VERSION})?(?:\.min)?\.js"),
    ("mootools", rf"(?:^|/)mootools(?:-{VERSION})?(?:\.min)?\.js"),
    ("prototype", rf"(?:^|/)prototype(?:-{VERSION})?(?:\.min)?\.js"),
    ("handlebars", rf"(?:^|/)handlebars(?:-{VERSION})?(?:\.min)?\.js"),
    ("knockout", rf"(?:^|/)knockout(?:-{VERSION})?(?:\.min)?\.js"),
    ("polyfillio", r"^https://polyfill\.io/v\d+/polyfill(?:\.min)?\.js"),
    ("aspnet-ajax", r"/ScriptResource\.axd\?"),
    ("htmx", rf"(?:^|/)htmx(?:-{VERSION})?(?:\.min)?\.js"),
    ("svelte", rf"(?:^|/)svelte(?:-{VERSION})?(?:\.min)?\.js"),
    ("woocommerce", r"/wp-content/plugins/woocommerce/"),
    ("shopify", r"^https://cdn\.shopify\.com/"),
    ("wix", r"^https://static\.wixstatic\.com/"),
    ("magento", r"/static/(?:version\d+/)?frontend/Magento/"),
    ("opencart", r"/catalog/view/theme/[^\s\"']+/"),
    ("bitrix", r"/bitrix/(?:js|css|templates)/"),
    # "odoo" is searched once, after the first occurrence of the folder.
    ("odoo", r"(?<![^\s\"'])(?>[^\s\"']*?/web/static/src/)[^\s\"']*odoo"),
    ("elementor", r"/wp-content/plugins/elementor/"),
    ("yoastseo", r"/wp-content/plugins/wordpress-seo/"),
    ("contactform7", r"/wp-content/plugins/contact-form-7/"),
    ("wpbakery", r"/wp-content/plugins/js_composer/"),
)
# Software of the server, recognized by the path of its files: they must be on the site. A
# JavaScript library counts wherever it comes from.
_SITE_SOFTWARE = frozenset(
    {
        "woocommerce",
        "magento",
        "opencart",
        "bitrix",
        "odoo",
        "elementor",
        "yoastseo",
        "contactform7",
        "wpbakery",
    }
)
_GENERATOR_RULES = (
    ("squarespace", r"^Squarespace\s+[0-9.]+$"),
    ("joomla", rf"^Joomla!(?:\s+{VERSION}|(?!\w))"),
    ("prestashop", rf"^PrestaShop(?:\s+{VERSION}|(?!\w))"),
    ("typo3", rf"^TYPO3(?:\s+{VERSION}|(?!\w))"),
    ("contao", rf"^Contao(?:\s+{VERSION}|(?!\w))"),
    ("moodle", rf"^Moodle(?:\s+{VERSION}|(?!\w))"),
    ("craftcms", rf"^Craft CMS(?:\s+{VERSION}|(?!\w))"),
    ("ghost", rf"^Ghost(?:\s+{VERSION}|(?!\w))"),
    ("mediawiki", rf"^MediaWiki(?:\s+{VERSION}|(?!\w))"),
    ("concretecms", rf"^Concrete CMS(?:\s+{VERSION}|(?!\w))"),
)
_HTML_ATTRIBUTE_RULES = (("webflow", "data-wf-site"),)
_COMPILED_ASSETS = tuple((name, re.compile(pattern, re.I)) for name, pattern in _ASSET_RULES)
_COMPILED_GENERATORS = tuple(
    (name, re.compile(pattern, re.I)) for name, pattern in _GENERATOR_RULES
)
_COOKIE_RULES = (
    ("phpbb", "phpbb3_"),
    ("xenforo", "xf_"),
    ("phpmyadmin", "pma_"),
)


def detect_extended(
    observation: ReconObservation, html: ObservationHTMLParser
) -> tuple[Component, ...]:
    http = observation.http
    components: list[Component] = []
    for name, header, pattern in _COMPILED_HEADERS:
        for value in http.header_values(header):
            for release in pattern.finditer(value):
                components.append(
                    component(
                        name,
                        release.group(1),
                        Evidence(http.url, f"header:{header}", release.group(0)),
                    )
                )
    for name, header in _VERSION_HEADERS:
        for value in http.header_values(header):
            match = re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,3}", value.strip())
            if match:
                components.append(
                    component(
                        name, match.group(0), Evidence(http.url, f"header:{header}", match.group(0))
                    )
                )
    for name, header in _PRESENT_HEADERS:
        if http.header_values(header):
            components.append(
                component(name, None, Evidence(http.url, f"header:{header}", "present"))
            )

    asset_urls = (*html.script_sources, *html.link_hrefs)
    for name, pattern in _COMPILED_ASSETS:
        for url in asset_urls:
            match = pattern.search(url)
            if match is None:
                continue
            if name in _SITE_SOFTWARE:
                if not pattern.search(site_path(http.url, url)):
                    continue
            elif not is_readable(http.url, url):
                continue
            version = match.group(1) if pattern.groups else None
            components.append(component(name, version, Evidence(http.url, "html:asset-url", url)))
            if not pattern.groups:
                break  # these addresses never give a version: one is enough
    for name, pattern in _COMPILED_GENERATORS:
        for generator in html.generators:
            match = pattern.search(generator.strip())
            if match:
                version = match.group(1) if pattern.groups else None
                components.append(
                    component(
                        name,
                        version,
                        Evidence(http.url, "html:meta-generator", generator.strip()),
                    )
                )
    for name, attribute in _HTML_ATTRIBUTE_RULES:
        if attribute in html.html_attributes:
            components.append(
                component(name, None, Evidence(http.url, "html:html-attribute", attribute))
            )
    for name, prefix in _COOKIE_RULES:
        if any(cookie.name.lower().startswith(prefix) for cookie in observation.cookies):
            components.append(
                component(
                    name,
                    None,
                    Evidence(http.url, "cookie:name", f"{prefix}*"),
                    Confidence.POSSIBLE,
                )
            )
    return tuple(components)
