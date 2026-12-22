import re

from patchwork.models import Component, Confidence, Evidence, ReconObservation
from patchwork.recon.html_parser import parse_html

_VERSION = r"([0-9]+(?:\.[0-9]+){0,3})"
_HEADER_RULES = (
    ("cloudflare", "server", "cloudflare"),
    ("litespeed", "server", "LiteSpeed"),
    ("nodejs", "x-powered-by", "Node.js"),
    ("iis", "server", "Microsoft-IIS"),
    ("caddy", "server", "Caddy"),
    ("envoy", "server", "envoy"),
    ("kestrel", "server", "Kestrel"),
    ("tomcat", "x-powered-by", "Tomcat"),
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
_COMPILED_HEADERS = tuple(
    (
        name,
        header,
        re.compile(rf"(?<![\w.-]){re.escape(token)}(?:/{_VERSION})?(?![\w.-])", re.I),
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
    ("jquery-ui", rf"(?:^|/)jquery-ui(?:-{_VERSION})?(?:\.min)?\.js"),
    ("bootstrap", rf"(?:^|/)bootstrap(?:-{_VERSION})?(?:\.min)?\.(?:js|css)"),
    ("underscore", rf"(?:^|/)underscore(?:-{_VERSION})?(?:-min|\.min)?\.js"),
    ("react", rf"(?:^|/)react(?:-{_VERSION})?(?:\.production)?(?:\.min)?\.js"),
    ("lodash", rf"(?:^|/)lodash(?:-{_VERSION})?(?:\.min)?\.js"),
    ("modernizr", rf"(?:^|/)modernizr(?:-{_VERSION})?(?:\.min)?\.js"),
    ("popper", rf"(?:^|/)popper(?:-{_VERSION})?(?:\.min)?\.js"),
    ("momentjs", rf"(?:^|/)moment(?:-{_VERSION})?(?:\.min)?\.js"),
    ("gsap", rf"(?:^|/)gsap(?:-{_VERSION})?(?:\.min)?\.js"),
    ("backbone", rf"(?:^|/)backbone(?:-{_VERSION})?(?:\.min)?\.js"),
    ("vuejs", rf"(?:^|/)vue(?:-{_VERSION})?(?:\.min)?\.js"),
    ("angular", rf"(?:^|/)angular(?:-{_VERSION})?(?:\.min)?\.js"),
    ("angularjs", rf"(?:^|/)angularjs(?:-{_VERSION})?(?:\.min)?\.js"),
    ("requirejs", rf"(?:^|/)require(?:-{_VERSION})?(?:\.min)?\.js"),
    ("mootools", rf"(?:^|/)mootools(?:-{_VERSION})?(?:\.min)?\.js"),
    ("prototype", rf"(?:^|/)prototype(?:-{_VERSION})?(?:\.min)?\.js"),
    ("handlebars", rf"(?:^|/)handlebars(?:-{_VERSION})?(?:\.min)?\.js"),
    ("knockout", rf"(?:^|/)knockout(?:-{_VERSION})?(?:\.min)?\.js"),
    ("polyfillio", r"^https://polyfill\.io/v\d+/polyfill(?:\.min)?\.js"),
    ("aspnet-ajax", r"/ScriptResource\.axd\?"),
    ("htmx", rf"(?:^|/)htmx(?:-{_VERSION})?(?:\.min)?\.js"),
    ("svelte", rf"(?:^|/)svelte(?:-{_VERSION})?(?:\.min)?\.js"),
    ("woocommerce", r"/wp-content/plugins/woocommerce/"),
    ("shopify", r"^https://cdn\.shopify\.com/"),
    ("wix", r"^https://static\.wixstatic\.com/"),
    ("magento", r"/static/(?:version\d+/)?frontend/Magento/"),
    ("opencart", r"/catalog/view/theme/[^\s\"']+/"),
    ("bitrix", r"/bitrix/(?:js|css|templates)/"),
    ("odoo", r"/web/static/src/[^\s\"']*odoo"),
    ("elementor", r"/wp-content/plugins/elementor/"),
    ("yoastseo", r"/wp-content/plugins/wordpress-seo/"),
    ("contactform7", r"/wp-content/plugins/contact-form-7/"),
    ("wpbakery", r"/wp-content/plugins/js_composer/"),
)
_GENERATOR_RULES = (
    ("squarespace", r"^Squarespace\s+[0-9.]+$"),
    ("joomla", rf"^Joomla!(?:\s+{_VERSION})?(?![\w])"),
    ("prestashop", rf"^PrestaShop(?:\s+{_VERSION})?(?![\w])"),
    ("typo3", rf"^TYPO3(?:\s+{_VERSION})?(?![\w])"),
    ("contao", rf"^Contao(?:\s+{_VERSION})?(?![\w])"),
    ("moodle", rf"^Moodle(?:\s+{_VERSION})?(?![\w])"),
    ("craftcms", rf"^Craft CMS(?:\s+{_VERSION})?(?![\w])"),
    ("ghost", rf"^Ghost(?:\s+{_VERSION})?(?![\w])"),
    ("mediawiki", rf"^MediaWiki(?:\s+{_VERSION})?(?![\w])"),
    ("concretecms", rf"^Concrete CMS(?:\s+{_VERSION})?(?![\w])"),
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


def detect_extended(observation: ReconObservation) -> tuple[Component, ...]:
    http = observation.http
    components: list[Component] = []
    for name, header, pattern in _COMPILED_HEADERS:
        for value in http.header_values(header):
            match = pattern.search(value)
            if match:
                components.append(
                    _component(
                        name, match.group(1), Evidence(http.url, f"header:{header}", match.group(0))
                    )
                )
    for name, header in _VERSION_HEADERS:
        for value in http.header_values(header):
            match = re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,3}", value.strip())
            if match:
                components.append(
                    _component(
                        name, match.group(0), Evidence(http.url, f"header:{header}", match.group(0))
                    )
                )
    for name, header in _PRESENT_HEADERS:
        if http.header_values(header):
            components.append(
                _component(name, None, Evidence(http.url, f"header:{header}", "present"))
            )

    html = parse_html(http.content)
    asset_urls = (*html.script_sources, *html.link_hrefs)
    for name, pattern in _COMPILED_ASSETS:
        for url in asset_urls:
            match = pattern.search(url)
            if match:
                version = match.group(1) if match.re.groups else None
                components.append(
                    _component(name, version, Evidence(http.url, "html:asset-url", url))
                )
                break
    for name, pattern in _COMPILED_GENERATORS:
        for generator in html.generators:
            match = pattern.search(generator.strip())
            if match:
                version = match.group(1) if match.re.groups else None
                components.append(
                    _component(
                        name,
                        version,
                        Evidence(http.url, "html:meta-generator", generator.strip()),
                    )
                )
                break
    for name, attribute in _HTML_ATTRIBUTE_RULES:
        if attribute in html.html_attributes:
            components.append(
                _component(name, None, Evidence(http.url, "html:html-attribute", attribute))
            )
    for name, prefix in _COOKIE_RULES:
        if any(cookie.name.lower().startswith(prefix) for cookie in observation.cookies):
            components.append(
                _component(
                    name,
                    None,
                    Evidence(http.url, "cookie:name", f"{prefix}*"),
                    Confidence.POSSIBLE,
                )
            )
    return tuple(components)


def _component(
    name: str,
    version: str | None,
    evidence: Evidence,
    confidence: Confidence = Confidence.PROBABLE,
) -> Component:
    return Component(name=name, version=version, evidence=(evidence,), confidence=confidence)
