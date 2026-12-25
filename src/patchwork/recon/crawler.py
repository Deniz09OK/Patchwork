from collections import deque
from dataclasses import dataclass
from urllib.robotparser import RobotFileParser

import httpx

from patchwork.models import ReconObservation
from patchwork.recon.collector import ReconCollector
from patchwork.recon.html_parser import parse_html
from patchwork.safety.client import USER_AGENT, TargetClient
from patchwork.safety.errors import (
    InvalidTargetError,
    NonPublicAddressError,
    OtherOriginError,
    RedirectPolicyError,
    RepeatedConnectionError,
    RepeatedThrottleError,
    ResponseTooLargeError,
    TLSRefusedError,
    describe_error,
)
from patchwork.safety.policy import origin

# Erreurs propres à une page : cette branche du crawl s'arrête, les autres continuent. Une
# redirection vers une autre origine est refusée (jamais suivie) et signalée.
_PAGE_ERRORS = (
    RedirectPolicyError,
    ResponseTooLargeError,
    NonPublicAddressError,
    InvalidTargetError,
    httpx.HTTPError,
)
# Erreurs qui concernent la cible ou le scan entier : continuer reviendrait à insister auprès
# d'une cible qui limite le débit ou ne répond plus, ou à dépasser la durée maximale du scan.
_FATAL_ERRORS = (RepeatedConnectionError, RepeatedThrottleError, TLSRefusedError, TimeoutError)
# Erreurs propres à robots.txt. Connexion TLS refusée, hôte non résolu et adresse non publique
# concernent la cible entière : elles remontent et font échouer le scan.
_ROBOTS_ERRORS = (RedirectPolicyError, ResponseTooLargeError, httpx.HTTPError)


@dataclass(frozen=True, slots=True)
class CrawlError:
    """Page non explorée, avec la raison."""

    url: str
    message: str
    fatal: bool = False


@dataclass(frozen=True, slots=True)
class CrawlResult:
    observations: tuple[ReconObservation, ...]
    errors: tuple[CrawlError, ...] = ()

    @property
    def interrupted(self) -> bool:
        """Vrai si le crawl s'est arrêté avant d'avoir épuisé ses pages (erreur de scan)."""
        return any(error.fatal for error in self.errors)


class BoundedCrawler:
    def __init__(self, client: TargetClient) -> None:
        self._client = client
        self._collector = ReconCollector(client)

    async def crawl(self, start_url: str) -> CrawlResult:
        """Explore la cible à partir de ``start_url``.

        ``max_pages`` borne les pages demandées, qu'elles réussissent ou échouent : une page
        refusée par robots.txt n'est pas demandée et ne compte pas, robots.txt non plus.

        Une erreur sur la page racine fait échouer le scan : il n'y a encore rien à conserver. Une
        redirection refusée est une réponse de la cible : elle est signalée, sans aucune page.
        Ensuite, une erreur propre à une page n'arrête que cette branche ; une erreur de scan
        (cible injoignable ou qui limite le débit, connexion TLS refusée, durée maximale dépassée)
        arrête le crawl. Dans les deux cas les observations déjà collectées sont conservées.
        """
        start = _canonical(self._client.transport.policy.validate_url(start_url))
        robots, robots_notice = await self._load_robots(start)
        queue = deque([(str(start), 0)])
        queued = {str(start)}
        observations: list[ReconObservation] = []
        errors: list[CrawlError] = []
        requested = 0  # pages demandées, en succès ou en erreur ; robots.txt n'y figure pas
        if robots_notice is not None:
            errors.append(CrawlError(str(start), robots_notice))
        elif not robots.can_fetch(USER_AGENT, str(start)):
            errors.append(CrawlError(str(start), _ROOT_REFUSED))

        while queue and requested < self._client.limits.max_pages:
            url, depth = queue.popleft()
            if not robots.can_fetch(USER_AGENT, url):
                continue
            requested += 1
            try:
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
                errors.append(CrawlError(url, message))
                continue
            observations.append(observation)
            if depth >= self._client.limits.max_depth:
                continue

            for link in parse_html(observation.http.content).links:
                try:
                    candidate = httpx.URL(observation.http.url).join(link)
                    candidate = self._client.transport.policy.validate_url(candidate)
                except (InvalidTargetError, httpx.InvalidURL, TypeError, ValueError):
                    continue
                candidate = _canonical(candidate.copy_with(fragment=None))
                if origin(start) != origin(candidate):
                    continue
                normalized = str(candidate)
                if normalized not in queued:
                    queued.add(normalized)
                    queue.append((normalized, depth + 1))
        return CrawlResult(tuple(observations), tuple(errors))

    async def _load_robots(self, start: httpx.URL) -> tuple[RobotFileParser, str | None]:
        """Charge robots.txt (RFC 9309) ; renvoie aussi l'avis à afficher si tout est interdit.

        2xx : règles du fichier. 401/403 : tout interdit (choix prudent, plus strict que la RFC).
        Autre 4xx : fichier indisponible, tout autorisé. 5xx ou fichier injoignable (erreur de
        transport, contenu trop gros, redirection refusée ou hors origine, débit limité) : tout
        interdit, donc aucune page explorée. Cible injoignable, connexion TLS refusée, hôte non
        résolu, adresse non publique ou durée maximale dépassée restent des erreurs de scan.
        """
        robots_url = start.copy_with(path="/robots.txt", query=None, fragment=None)
        robots = RobotFileParser(str(robots_url))
        try:
            response = await self._client.get(str(robots_url))
        except RepeatedThrottleError:
            return _forbid_all(robots), _unreachable("the target is rate limiting (429/503)")
        except _ROBOTS_ERRORS as error:
            return _forbid_all(robots), _unreachable(describe_error(error))
        status = response.status_code
        if status in {401, 403} or status >= 500:
            return _forbid_all(robots), _unreachable(f"HTTP {status}")
        if status >= 400:
            robots.parse([])
        else:
            robots.parse(_readable_lines(response.content.decode("utf-8", errors="replace")))
        return robots, None


_ROOT_REFUSED = "crawling forbidden: the root page is refused by the robots.txt rules"
# A link often leads to the service of somebody else, such as a login page: no advice to scan it.
_LINK_NOT_FOLLOWED = "The page redirects to another origin, which Patchwork does not follow."
_RULES = frozenset({"allow", "disallow"})
_UNUSED_RECORDS = frozenset({"crawl-delay", "request-rate"})


def _unreachable(reason: str) -> str:
    return f"crawling forbidden: robots.txt is unreachable or inaccessible (RFC 9309): {reason}"


def _readable_lines(text: str) -> list[str]:
    """Lines of robots.txt without those that would stop the parser of Python.

    RFC 9309 asks to follow the rules that can be parsed: a rule with an unreadable address is
    ignored alone. ``Crawl-delay`` and ``Request-rate`` are not in the RFC, and Patchwork does not
    use them: they are never read.
    """
    alone = RobotFileParser()
    lines = []
    for line in text.splitlines():
        record = line.partition("#")[0].partition(":")[0].strip().lower()
        if record in _UNUSED_RECORDS:
            continue
        if record in _RULES:
            try:
                alone.parse(["User-agent: *", line])
            except ValueError:
                continue
        lines.append(line)
    return lines


def _forbid_all(robots: RobotFileParser) -> RobotFileParser:
    robots.parse(["User-agent: *", "Disallow: /"])
    return robots


def _canonical(url: httpx.URL) -> httpx.URL:
    """Écrit le chemin vide en « / » : « http://hote » et « http://hote/ » sont la même page."""
    return url.copy_with(raw_path=url.raw_path)
