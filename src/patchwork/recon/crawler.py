from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass, replace
from urllib.parse import unquote
from urllib.robotparser import RobotFileParser

import httpx

from patchwork.addresses import check_address
from patchwork.fingerprint.common import MAX_VERSIONS, TimeLimit, VersionLimit
from patchwork.fingerprint.engine import FingerprintEngine
from patchwork.models import ReconObservation
from patchwork.recon.collector import ReconCollector
from patchwork.recon.html_parser import MAX_LINKS_PER_PAGE, ObservationHTMLParser, parse_html
from patchwork.safety.client import USER_AGENT, TargetClient
from patchwork.safety.errors import (
    InvalidTargetError,
    LongWaitError,
    NonPublicAddressError,
    OtherOriginError,
    RedirectPolicyError,
    RepeatedConnectionError,
    RepeatedThrottleError,
    ResponseTooLargeError,
    ResponseTooSlowError,
    TLSRefusedError,
    UnreadCompressionError,
    describe_error,
)
from patchwork.safety.policy import origin

# Erreurs propres à une page : cette branche du crawl s'arrête, les autres continuent. Une
# redirection vers une autre origine est refusée (jamais suivie) et signalée.
_PAGE_ERRORS = (
    RedirectPolicyError,
    ResponseTooLargeError,
    ResponseTooSlowError,
    UnreadCompressionError,
    NonPublicAddressError,
    InvalidTargetError,
    httpx.HTTPError,
)
# Erreurs qui concernent la cible ou le scan entier : continuer reviendrait à insister auprès
# d'une cible qui limite le débit ou ne répond plus, ou à dépasser la durée maximale du scan.
_FATAL_ERRORS = (RepeatedConnectionError, RepeatedThrottleError, TLSRefusedError, TimeoutError)
# Erreurs propres à robots.txt. Connexion TLS refusée, hôte non résolu et adresse non publique
# concernent la cible entière : elles remontent et font échouer le scan.
_ROBOTS_ERRORS = (
    RedirectPolicyError,
    ResponseTooLargeError,
    ResponseTooSlowError,
    UnreadCompressionError,
    LongWaitError,
    httpx.HTTPError,
)


@dataclass(frozen=True, slots=True)
class CrawlError:
    """Page non explorée, ou explorée en partie, avec la raison."""

    url: str
    message: str
    fatal: bool = False


@dataclass(frozen=True, slots=True)
class CrawlResult:
    observations: tuple[ReconObservation, ...]
    errors: tuple[CrawlError, ...] = ()

    @property
    def interrupted(self) -> bool:
        """Vrai si le résultat est partiel : crawl arrêté avant la fin, page de départ en erreur,
        liens ou versions ignorés, page dont la compression n'est pas lue ou coupée avant la fin."""
        return any(error.fatal for error in self.errors)


class BoundedCrawler:
    def __init__(self, client: TargetClient) -> None:
        self._client = client
        self._collector = ReconCollector(client)
        self._engine = FingerprintEngine()

    async def crawl(self, start_url: str) -> CrawlResult:
        """Explore la cible à partir de ``start_url``.

        ``max_pages`` borne les pages demandées, qu'elles réussissent ou échouent : une page
        refusée par robots.txt n'est pas demandée et ne compte pas, robots.txt non plus.

        Une erreur sur la page racine fait échouer le scan : il n'y a encore rien à conserver. Une
        redirection refusée est une réponse de la cible : elle est signalée, sans aucune page. Une
        page de départ qui répond 400 ou plus, sauf 429 et 503, est lue et explorée comme les
        autres, mais le résultat est partiel : ce n'est pas la page demandée. Sur une page liée, ce
        statut est courant et ne change rien. Ensuite, une erreur propre à une page n'arrête que
        cette branche ; une erreur de scan (cible injoignable ou qui limite le débit, connexion TLS
        refusée, durée maximale dépassée) arrête le crawl. Dans les deux cas les observations déjà
        collectées sont conservées.

        Chaque page n'est lue qu'une fois : ses liens et ses technologies viennent de cette lecture.
        Lecture et détection comptent dans la durée maximale, comme les requêtes : si elle est
        dépassée, ce qui a déjà été trouvé est conservé et le crawl s'arrête là. Au-delà de
        ``MAX_LINKS_PER_PAGE``, les liens d'une page sont ignorés : le crawl est incomplet s'il
        restait des pages à demander. Il l'est aussi au-delà de ``MAX_VERSIONS`` versions d'une même
        technologie.
        """
        start = _canonical(self._client.transport.policy.validate_url(start_url))
        robots, robots_notice = await self._load_robots(start)
        queue = deque([(str(start), 0)])
        queued = {str(start)}
        observations: list[ReconObservation] = []
        errors: list[CrawlError] = []
        requested = 0  # pages demandées, en succès ou en erreur ; robots.txt n'y figure pas
        pages_with_ignored_links: list[str] = []
        versions = VersionLimit()
        if robots_notice is not None:
            errors.append(CrawlError(str(start), robots_notice))
        elif not robots.can_fetch(USER_AGENT, str(start)):
            errors.append(CrawlError(str(start), _ROOT_REFUSED))

        while queue and requested < self._client.limits.max_pages:
            url, depth = queue.popleft()
            try:
                self._client.check_scan_time()  # no request is sent for a page that is refused
                if not robots.can_fetch(USER_AGENT, url):
                    continue
                requested += 1
                observation = await self._collector.collect(url)
            except _FATAL_ERRORS as error:
                if depth == 0 and not observations:
                    raise
                errors.append(CrawlError(url, describe_error(error), fatal=True))
                break
            except _PAGE_ERRORS as error:
                if depth == 0 and not isinstance(error, RedirectPolicyError):
                    raise
                elsewhere = depth > 0 and isinstance(error, OtherOriginError)
                message = _LINK_NOT_FOLLOWED if elsewhere else describe_error(error)
                partial = isinstance(error, UnreadCompressionError)
                errors.append(CrawlError(url, message, fatal=partial))
                continue

            page = parse_html(observation.http.content, self._client.check_scan_time)
            limit = TimeLimit(self._client.check_scan_time)
            found = self._engine.detect_page(observation, page, limit)
            components, exceeded = versions.keep(found)
            observations.append(replace(observation, components=components))
            if depth == 0 and observation.http.status_code >= 400:
                reason = _start_page_error(observation.http.status_code)
                errors.append(CrawlError(observation.http.url, reason, fatal=True))
            if observation.http.unfinished:
                errors.append(CrawlError(observation.http.url, _PARTLY_READ, fatal=True))
            errors.extend(
                CrawlError(observation.http.url, _versions_ignored(name), fatal=True)
                for name in exceeded
            )
            in_time = page.complete and limit.complete
            followed = depth < self._client.limits.max_depth
            if in_time and followed and requested < self._client.limits.max_pages:
                if page.links_ignored:
                    pages_with_ignored_links.append(observation.http.url)
                try:
                    for link in self._internal_links(page, httpx.URL(observation.http.url), start):
                        if link not in queued:
                            queued.add(link)
                            queue.append((link, depth + 1))
                except TimeoutError:
                    in_time = False
            if not in_time:
                errors.append(CrawlError(observation.http.url, _PARTLY_ANALYZED, fatal=True))
                break

        if requested < self._client.limits.max_pages:
            errors.extend(
                CrawlError(url, _LINKS_IGNORED, fatal=True) for url in pages_with_ignored_links
            )
        return CrawlResult(tuple(observations), tuple(errors))

    def _internal_links(
        self, page: ObservationHTMLParser, page_url: httpx.URL, start: httpx.URL
    ) -> Iterator[str]:
        """The links of a page that stay on the origin of the scan, as addresses to request."""
        scan_origin = origin(start)
        for link in page.links:
            self._client.check_scan_time()
            try:
                check_address(link)
                candidate = self._client.transport.policy.validate_url(page_url.join(link))
                candidate = _canonical(candidate.copy_with(fragment=None))
                address = str(candidate)
                check_address(address)
            except (InvalidTargetError, httpx.InvalidURL, TypeError, ValueError):
                continue
            if origin(candidate) == scan_origin:
                yield address

    async def _load_robots(self, start: httpx.URL) -> tuple[RobotFileParser, str | None]:
        """Charge robots.txt (RFC 9309) ; renvoie aussi l'avis à afficher si tout est interdit.

        2xx : règles du fichier. 401/403 : tout interdit (choix prudent, plus strict que la RFC).
        Autre 4xx : fichier indisponible, tout autorisé. 5xx ou fichier injoignable (erreur de
        transport, contenu trop gros ou trop lent, compression non lue ou coupée avant la fin,
        redirection refusée ou hors origine, débit limité) : tout interdit, donc aucune page
        explorée. Cible injoignable, connexion TLS refusée, hôte non résolu, adresse non publique ou
        durée maximale dépassée restent des erreurs de scan.
        """
        robots_url = start.copy_with(path="/robots.txt", query=None, fragment=None)
        robots = RobotFileParser(str(robots_url))
        try:
            response = await self._client.get(str(robots_url))
        except _ROBOTS_ERRORS as error:
            return _forbid_all(robots), _unreachable(describe_error(error))
        except RepeatedThrottleError:
            return _forbid_all(robots), _unreachable("the target is rate limiting (429/503)")
        status = response.status_code
        if status in _ACCESS_REFUSED or status >= 500:
            reason = _ACCESS_REFUSED.get(status, f"HTTP {status}")
            return _forbid_all(robots), _unreachable(reason)
        if status >= 400:
            robots.parse([])
        elif response.unfinished:
            return _forbid_all(robots), _unreachable("its compressed data stops before the end")
        else:
            robots.parse(_readable_lines(response.content.decode("utf-8", errors="replace")))
        return robots, None


_ROOT_REFUSED = "crawling forbidden: the root page is refused by the robots.txt rules"
# A link often leads to the service of somebody else, such as a login page: no advice to scan it.
_LINK_NOT_FOLLOWED = "The page redirects to another origin, which Patchwork does not follow."
_PARTLY_ANALYZED = "This page was only partly analyzed: the maximum scan duration is exceeded."
_PARTLY_READ = "This page was only partly read: its compressed data stops before the end."
_LINKS_IGNORED = (
    f"This page has more than {MAX_LINKS_PER_PAGE} different links: the next ones were ignored."
)
_ACCESS_REFUSED = {
    401: "the site asks for a password (HTTP 401)",
    403: "the site refuses access (HTTP 403)",
}
_MISSING = "it does not exist. Scan the address of a page that exists."
_START_PAGE_ERRORS = {
    401: (
        "the site asks for a password, and Patchwork does not log in. "
        "Scan a page that is open to everyone."
    ),
    403: "the site refuses access to it. Scan a page that the site allows.",
    404: _MISSING,
    410: _MISSING,
}
_RULES = frozenset({"allow", "disallow"})
# A path begins with "/": this rule never applies. It keeps the place of an ignored one, because the
# "User-agent" lines that no rule separates share the same rules.
_IGNORED_RULE = "Disallow: -"
_UNUSED_RECORDS = frozenset({"crawl-delay", "request-rate"})


def _versions_ignored(name: str) -> str:
    return (
        f"More than {MAX_VERSIONS} different versions of {name} were found: "
        "the next ones were ignored."
    )


def _start_page_error(status: int) -> str:
    """Why the results are partial if the start page answers with an error, and what to do."""
    other = (
        "the site is in error. Scan it again when it works."
        if status >= 500
        else "this is an error. Scan a page that the site gives normally."
    )
    return f"The start page answers HTTP {status}: {_START_PAGE_ERRORS.get(status, other)}"


def _unreachable(reason: str) -> str:
    return f"crawling forbidden: robots.txt is unreachable or inaccessible: {reason}"


def _readable_lines(text: str) -> list[str]:
    """Lines of robots.txt without those that would stop the parser of Python.

    RFC 9309 asks to follow the rules that can be parsed: a rule with an unreadable address is
    ignored alone. So is a rule that is too long, once decoded, to match a link that is followed.
    ``Crawl-delay`` and ``Request-rate`` are not in the RFC, and Patchwork does not use them: they
    are never read.
    """
    alone = RobotFileParser()
    lines = []
    for line in text.splitlines():
        name, _, value = line.partition("#")[0].partition(":")
        record = name.strip().lower()
        if record in _UNUSED_RECORDS:
            continue
        if record in _RULES:
            try:
                check_address(unquote(value.strip()))
                alone.parse(["User-agent: *", line])
            except ValueError:
                line = _IGNORED_RULE
        lines.append(line)
    return lines


def _forbid_all(robots: RobotFileParser) -> RobotFileParser:
    robots.parse(["User-agent: *", "Disallow: /"])
    return robots


def _canonical(url: httpx.URL) -> httpx.URL:
    """Écrit le chemin vide en « / » : « http://hote » et « http://hote/ » sont la même page."""
    return url.copy_with(raw_path=url.raw_path)
