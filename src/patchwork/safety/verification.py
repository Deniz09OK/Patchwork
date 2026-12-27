"""Vérification de propriété : prouve que l'utilisateur contrôle la cible avant tout mode actif.

Deux méthodes, essayées dans cet ordre, pour **deux requêtes au plus** (aucune nouvelle tentative,
aucune redirection suivie) :

1. fichier ``/.well-known/patchwork-verify.txt`` (1 Kio au plus), contenant uniquement le jeton ;
2. balise ``<meta name="patchwork-verify" content="...">`` dans le ``<head>`` de la page d'accueil
   (64 Kio au plus).

Garanties : tout passe par ``TargetClient`` (donc par la politique de ``safety``) ; l'hôte est
résolu **une seule fois**, les adresses validées sont épinglées (requêtes et preuve) ;
HTTPS est obligatoire pour un hôte public ; seul le loopback est exempté de preuve ; le jeton est
comparé par son empreinte en temps constant et n'est jamais écrit dans un message, un journal ou
une exception ; au moindre doute, aucune preuve n'est délivrée (échec fermé).
"""

import hashlib
import hmac
import ipaddress
import posixpath
from collections.abc import Callable
from datetime import UTC, datetime
from enum import StrEnum

import httpx

from patchwork.config import ScanLimits
from patchwork.markup import TolerantHTMLParser
from patchwork.safety.client import REDIRECT_STATUSES, TargetClient
from patchwork.safety.errors import (
    InvalidTargetError,
    NestedCompressionError,
    ResponseTooLargeError,
    TargetSafetyError,
    TLSRefusedError,
    UnreadCompressionError,
)
from patchwork.safety.ownership import (
    CHALLENGE_TTL,
    Challenge,
    ChallengeStore,
    Origin,
    OwnershipMethod,
    OwnershipProof,
    _grant,
)
from patchwork.safety.policy import HostResolver, TargetPolicy, effective_port

FILE_PATH = "/.well-known/patchwork-verify.txt"
FILE_LIMIT_BYTES = 1024
PAGE_LIMIT_BYTES = 64 * 1024
META_NAME = "patchwork-verify"
_FETCH_DURATION_SECONDS = 30
_ABSENT_STATUSES = frozenset({401, 403, 404, 410})
#: What a head can hold: elements without content, and others whose content is only text for a
#: browser. ``<template>`` is left out: it holds a page of its own.
_EMPTY_ELEMENTS = frozenset({"base", "basefont", "bgsound", "link", "meta"})
_TEXT_ELEMENTS = frozenset({"noframes", "noscript", "script", "style", "title"})
_HTML_SPACES = "\t\n\f\r "


class RefusalReason(StrEnum):
    """Pourquoi aucune preuve n'a été délivrée."""

    NO_CHALLENGE = "no_challenge"  # défi absent ou expiré
    EXPIRED = "expired"  # le défi a expiré pendant la vérification
    INSECURE_SCHEME = "insecure_scheme"  # HTTP sur un hôte public
    NOT_PROVEN = "not_proven"  # le jeton n'a pas été trouvé ou ne correspond pas
    UNAVAILABLE = "unavailable"  # erreurs réseau : rien n'a pu être établi


class Outcome(StrEnum):
    """Résultat d'une méthode ; ne contient jamais le jeton ni le contenu reçu."""

    ABSENT = "absent"
    MISMATCH = "mismatch"
    REDIRECT = "redirect"
    REDIRECT_CROSS_ORIGIN = "redirect_cross_origin"
    TOO_LARGE = "too_large"
    NESTED_COMPRESSION = "nested_compression"
    UNREAD_COMPRESSION = "unread_compression"
    UNFINISHED = "unfinished"
    NOT_IN_HEAD = "not_in_head"
    NOT_A_PAGE = "not_a_page"
    AMBIGUOUS = "ambiguous"
    ERROR = "error"


_OUTCOME_TEXT = {
    Outcome.ABSENT: "nothing is published",
    Outcome.MISMATCH: "content is published but does not match the challenge",
    Outcome.REDIRECT: "redirect not followed (the proof must be served directly)",
    Outcome.REDIRECT_CROSS_ORIGIN: "redirect to another origin refused (not contacted)",
    Outcome.TOO_LARGE: "response too large",
    Outcome.NESTED_COMPRESSION: "response compressed more than once: not read",
    Outcome.UNREAD_COMPRESSION: "response compressed in a way that Patchwork does not read",
    Outcome.UNFINISHED: "response cut before the end of its compressed data: refused",
    Outcome.NOT_IN_HEAD: "tag found outside the <head> element: ignored",
    Outcome.NOT_A_PAGE: "response not shown as an HTML page: refused",
    Outcome.AMBIGUOUS: "duplicated or malformed tag: refused",
    Outcome.ERROR: "network error or unusable response",
}
# Rien n'a pu être lu en entier : ces résultats ne disent pas si la preuve est publiée.
_UNREAD = frozenset(
    {
        Outcome.ERROR,
        Outcome.NESTED_COMPRESSION,
        Outcome.UNREAD_COMPRESSION,
        Outcome.UNFINISHED,
    }
)
_REASON_TEXT = {
    RefusalReason.NO_CHALLENGE: "no valid challenge for this origin (missing or expired): "
    "run patchwork verify <url> first",
    RefusalReason.EXPIRED: "the challenge expired during the verification",
    RefusalReason.INSECURE_SCHEME: "HTTPS is mandatory for a public host",
    RefusalReason.NOT_PROVEN: "the challenge token was not found on the target",
    RefusalReason.UNAVAILABLE: "the target could not be queried",
}
#: The tag may be there, but it proves nothing in such a page. The file has no such limit.
_FILE_IS_BETTER = frozenset({Outcome.NOT_A_PAGE, Outcome.NOT_IN_HEAD})


class VerificationRefused(Exception):
    """Aucune preuve : le message ne contient ni jeton ni contenu reçu de la cible."""

    def __init__(
        self, reason: RefusalReason, attempts: tuple[tuple[str, Outcome], ...] = ()
    ) -> None:
        details = "; ".join(f"{method}: {_OUTCOME_TEXT[outcome]}" for method, outcome in attempts)
        message = f"Verification refused: {_REASON_TEXT[reason]}"
        if details:
            message += f" ({details})"
        if any(outcome in _FILE_IS_BETTER for _, outcome in attempts):
            message += f". Publish the file {FILE_PATH} instead of the tag"
        super().__init__(message)
        self.reason = reason
        self.attempts = attempts

    @property
    def infrastructure(self) -> bool:
        """Vrai si l'échec vient du réseau plutôt que d'une preuve absente ou refusée."""
        return self.reason is RefusalReason.UNAVAILABLE


class PinnedResolver(HostResolver):
    """Renvoie toujours les adresses déjà validées : aucune nouvelle résolution DNS."""

    def __init__(self, addresses: tuple[str, ...]) -> None:
        self.addresses = addresses

    async def resolve(self, host: str, port: int) -> tuple[str, ...]:
        return self.addresses


async def verify_ownership(
    store: ChallengeStore,
    origin: Origin,
    *,
    allow_private: bool = False,
    resolver: HostResolver | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    exempt_loopback: bool = True,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> OwnershipProof:
    """Délivre une preuve de propriété ou lève ``VerificationRefused`` (ou une erreur de safety).

    ``exempt_loopback=False`` désactive l'exemption : réservé aux tests, qui doivent exercer la
    vérification réseau sur un serveur local. Le désactiver ne peut que durcir la vérification.
    """
    policy = TargetPolicy(allow_private=allow_private, resolver=resolver)
    addresses = await policy.resolver.resolve(origin.host, origin.port)  # une seule résolution
    policy.validate_addresses(origin.host, addresses)
    pinned = tuple(sorted(set(addresses)))
    parsed = [ipaddress.ip_address(address) for address in pinned]
    now = clock().astimezone(UTC)

    if exempt_loopback and all(address.is_loopback for address in parsed):
        return _grant(
            origin,
            OwnershipMethod.LOOPBACK,
            verified_at=now,
            expires_at=now + CHALLENGE_TTL,
            fingerprint=None,
            pinned_addresses=pinned,
        )
    if origin.scheme != "https" and any(address.is_global for address in parsed):
        raise VerificationRefused(RefusalReason.INSECURE_SCHEME)
    challenge = store.get(origin)
    if challenge is None:
        raise VerificationRefused(RefusalReason.NO_CHALLENGE)

    attempts: list[tuple[str, Outcome]] = []
    method: OwnershipMethod | None = None
    for candidate, label, fetch in (
        (OwnershipMethod.WELL_KNOWN, ".well-known file", _check_file),
        (OwnershipMethod.META, "meta tag", _check_page),
    ):
        outcome = await fetch(origin, challenge, pinned, allow_private, transport)
        if outcome is None:
            method = candidate
            break
        attempts.append((label, outcome))
    if method is None:
        nothing_read = all(outcome in _UNREAD for _, outcome in attempts)
        reason = RefusalReason.UNAVAILABLE if nothing_read else RefusalReason.NOT_PROVEN
        raise VerificationRefused(reason, tuple(attempts))

    verified_at = clock().astimezone(UTC)
    if challenge.is_expired(verified_at):
        raise VerificationRefused(RefusalReason.EXPIRED)
    return _grant(
        origin,
        method,
        verified_at=verified_at,
        expires_at=challenge.expires_at,
        fingerprint=challenge.fingerprint,
        pinned_addresses=pinned,
    )


def _matches(candidate: str, challenge: Challenge) -> bool:
    """Compare les empreintes en temps constant : le jeton lui-même n'est jamais comparé."""
    digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
    return hmac.compare_digest(digest, challenge.token_sha256)


async def _fetch(
    origin: Origin,
    path: str,
    limit: int,
    pinned: tuple[str, ...],
    allow_private: bool,
    transport: httpx.AsyncBaseTransport | None,
) -> tuple[Outcome | None, bytes]:
    """Une seule requête GET, sans nouvelle tentative ni redirection ; sinon un résultat d'échec."""
    limits = ScanLimits(max_response_bytes=limit, scan_duration_seconds=_FETCH_DURATION_SECONDS)
    url = f"{origin}{path}"
    try:
        async with TargetClient(
            limits=limits,
            allow_private=allow_private,
            resolver=PinnedResolver(pinned),
            transport=transport,
        ) as client:
            response = await client.get(url, follow_redirects=False, max_attempts=1)
    except TLSRefusedError:
        raise  # the other method would meet the same refusal: one connection, and no proof
    except ResponseTooLargeError:
        return Outcome.TOO_LARGE, b""
    except NestedCompressionError:
        return Outcome.NESTED_COMPRESSION, b""
    except UnreadCompressionError:
        return Outcome.UNREAD_COMPRESSION, b""
    except (TargetSafetyError, httpx.HTTPError, TimeoutError):
        return Outcome.ERROR, b""
    if response.status_code in REDIRECT_STATUSES:
        return _redirect_outcome(origin, response.url, response.headers.get("location")), b""
    if response.status_code in _ABSENT_STATUSES:
        return Outcome.ABSENT, b""
    if response.status_code == 200 and path == "/" and not _is_page(response.headers):
        return Outcome.NOT_A_PAGE, b""
    if response.status_code != 200:
        return Outcome.ERROR, b""
    if response.unfinished:
        return Outcome.UNFINISHED, b""
    return None, response.content


def _is_page(headers: httpx.Headers) -> bool:
    """Whether a browser shows the response as an HTML page.

    A text or a file that the site only gives back can come from a visitor: it proves nothing.
    Without these headers, the response is read.
    """
    kind = str(headers.get("content-type", "text/html"))
    disposition = str(headers.get("content-disposition", "inline"))
    names = [value.partition(";")[0].strip().lower() for value in (kind, disposition)]
    return names == ["text/html", "inline"]


def _redirect_outcome(origin: Origin, current: httpx.URL, location: str | None) -> Outcome:
    """Classe une redirection sans la suivre. Une adresse malformée ou hors HTTP(S) est une erreur
    (jamais une preuve) ; celle que httpx refuse d'analyser échoue déjà dans la requête."""
    try:
        target = current.join(location or "")
        destination = (target.scheme.lower(), target.host.lower(), effective_port(target))
    except (InvalidTargetError, httpx.InvalidURL, ValueError):
        return Outcome.ERROR  # URL malformée ou hors HTTP(S) : jamais une preuve
    same_origin = destination == (origin.scheme, origin.host, origin.port)
    return Outcome.REDIRECT if same_origin else Outcome.REDIRECT_CROSS_ORIGIN


def home_leads_to_another_page(origin: Origin, location: str | None) -> bool:
    """Whether a redirect of ``/`` leads to another path of the same origin. Nothing is requested.

    It does not if it leads to ``/`` itself, whatever its parameters and the way it is written, to
    another origin, or to an address that cannot be read.
    """
    home = httpx.URL(f"{origin}/")
    if _redirect_outcome(origin, home, location) is not Outcome.REDIRECT:
        return False
    path = home.join(location or "").path.replace("\\", "/")  # already decoded
    names = "/".join(name.partition(";")[0] for name in path.split("/"))
    return posixpath.normpath(names).strip("/") != ""


async def _check_file(
    origin: Origin,
    challenge: Challenge,
    pinned: tuple[str, ...],
    allow_private: bool,
    transport: httpx.AsyncBaseTransport | None,
) -> Outcome | None:
    failure, content = await _fetch(
        origin, FILE_PATH, FILE_LIMIT_BYTES, pinned, allow_private, transport
    )
    if failure is not None:
        return failure
    try:
        # Seuls les espaces et fins de ligne autour du jeton sont tolérés.
        candidate = content.decode("utf-8").strip()
    except UnicodeDecodeError:
        return Outcome.MISMATCH
    return None if _matches(candidate, challenge) else Outcome.MISMATCH


async def _check_page(
    origin: Origin,
    challenge: Challenge,
    pinned: tuple[str, ...],
    allow_private: bool,
    transport: httpx.AsyncBaseTransport | None,
) -> Outcome | None:
    failure, content = await _fetch(origin, "/", PAGE_LIMIT_BYTES, pinned, allow_private, transport)
    if failure is not None:
        return failure
    parser = _HeadMetaParser()
    parser.feed(content.decode("utf-8-sig", errors="replace"))
    parser.close()
    if len(parser.in_head) > 1:
        return Outcome.AMBIGUOUS
    if not parser.in_head:
        return Outcome.NOT_IN_HEAD if parser.outside_head else Outcome.ABSENT
    value = parser.in_head[0]
    if value is None:
        return Outcome.AMBIGUOUS
    # Contenu exact : aucun espace n'est toléré autour du jeton dans la balise.
    return None if _matches(value, challenge) else Outcome.MISMATCH


class _HeadMetaParser(TolerantHTMLParser):
    """Finds the ``<meta name="patchwork-verify">`` tags, and tells which ones are in the head.

    The head must be written in the page, before any content. It ends as in a browser: at its end
    tag, at the first element that it cannot hold, or at the first text. A zone of text, such as a
    title, is ignored and only ends at its own end tag. If a browser could read the page in another
    way, the head is over: a tag that comes later proves nothing.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_head: list[str | None] = []
        self.outside_head = 0
        self._head_open = False
        self._head_done = False
        self._zone: str | None = None

    def _end_head(self) -> None:
        self._head_open, self._head_done, self._zone = False, True, None

    def _check_zone(self, text: str) -> None:
        """A browser also ends a zone at an end tag inside a comment or an attribute."""
        if self._zone is not None and f"</{self._zone}" in text.lower():
            self._end_head()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._check_zone(self.get_starttag_text() or "")
        if tag == "meta" and self._is_verification_meta(attrs):
            if self._head_open and self._zone is None:
                self.in_head.append(self._content(attrs))
            else:
                self.outside_head += 1
        if self._zone is not None or tag == "html":
            return
        if tag == "head":
            self._head_open = not self._head_done
        elif self._head_open and tag in _TEXT_ELEMENTS:
            self._zone = tag
        elif not (self._head_open and tag in _EMPTY_ELEMENTS):
            self._end_head()

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """A browser ignores the slash of ``<title/>``: what follows it is inside the title."""
        if tag in _TEXT_ELEMENTS:
            self._end_head()
        self.handle_starttag(tag, attrs)

    def parse_endtag(self, i: int) -> int:
        """``</ title>`` is no end tag for a browser, but it is one for some versions of Python."""
        if self.rawdata[i + 2 : i + 3].isspace():
            self._end_head()
        return super().parse_endtag(i)

    def handle_endtag(self, tag: str) -> None:
        if self._zone is None:
            if tag in {"head", "body", "html", "br"}:
                self._end_head()
        elif tag == self._zone:
            self._zone = None

    def handle_data(self, data: str) -> None:
        self._check_zone(data)
        if self._zone is None and data.strip(_HTML_SPACES):
            self._end_head()

    def handle_comment(self, data: str) -> None:
        self._check_zone(data)
        if data.startswith((">", "->")) or "--!>" in data:  # a browser ends this comment earlier
            self._end_head()

    def unknown_decl(self, data: str) -> None:
        self._end_head()

    @staticmethod
    def _is_verification_meta(attrs: list[tuple[str, str | None]]) -> bool:
        name = next((value for key, value in attrs if key == "name"), None)
        return name is not None and name.lower() == META_NAME

    @staticmethod
    def _content(attrs: list[tuple[str, str | None]]) -> str | None:
        value = next((value for key, value in attrs if key == "content"), None)
        return value or None
