"""Défi de propriété local : base de la vérification de contrôle d'une cible (mode active-safe).

Ce module ne fait **aucune requête réseau ni résolution DNS** : il crée et conserve des défis, il
ne vérifie rien à distance (la vérification est un jalon suivant).

- Le jeton est aléatoire (``secrets.token_urlsafe(32)``), affiché une seule fois à l'utilisateur et
  **jamais écrit en clair** : seul son SHA-256 est conservé, avec l'origine normalisée et les dates.
- Un seul défi valide par origine ; il expire au bout de 24 heures.
- Le fichier d'état n'est pas une frontière de sécurité : il n'accorde rien à lui seul. Une preuve
  de propriété exige que le jeton soit publié sur la cible, ce qu'un fichier local falsifié ne
  permet pas.
"""

import contextlib
import hashlib
import ipaddress
import json
import os
import re
import secrets
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

CHALLENGE_TTL = timedelta(hours=24)
STATE_VERSION = 1
MAX_STATE_BYTES = 64 * 1024
MAX_CHALLENGES = 200
FINGERPRINT_LENGTH = 12
_CLOCK_SKEW = timedelta(minutes=5)
_TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
_DEFAULT_PORTS = {"http": 80, "https": 443}
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_NUMERIC_LABEL = re.compile(r"^(0x[0-9a-f]+|[0-9]+)$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_FINGERPRINT = re.compile(rf"^[0-9a-f]{{{FINGERPRINT_LENGTH}}}$")
_ENTRY_KEYS = {"origin", "token_sha256", "created_at", "expires_at"}


class InvalidOriginError(ValueError):
    """URL qui n'est pas une origine (schéma, hôte et port) bien formée."""


class OwnershipMethod(StrEnum):
    """Façon dont le contrôle de la cible a été établi."""

    WELL_KNOWN = "well-known"
    META = "meta"
    LOOPBACK = "loopback"


@dataclass(frozen=True, slots=True)
class Origin:
    """Origine normalisée : schéma, hôte (minuscules, IDN en ASCII, IP canonique), port."""

    scheme: str
    host: str
    port: int

    @classmethod
    def parse(cls, value: str) -> "Origin":
        """Normalise une URL réduite à son origine ; refuse chemin, requête, fragment, identité."""
        text = value.strip()
        if not text:
            raise InvalidOriginError("l'URL est vide")
        if any(
            character.isspace() or ord(character) < 32 or character == "\\" for character in text
        ):
            raise InvalidOriginError("l'URL contient un espace, un caractère de contrôle ou « \\ »")
        try:
            parts = urlsplit(text)
            port = parts.port
            hostname = parts.hostname
        except ValueError:
            raise InvalidOriginError("l'URL est mal formée") from None
        scheme = parts.scheme.lower()
        if scheme not in _DEFAULT_PORTS or not parts.netloc:
            raise InvalidOriginError("un schéma http:// ou https:// et un hôte sont requis")
        if "@" in parts.netloc:
            raise InvalidOriginError("les identifiants dans l'URL sont refusés")
        if "?" in text or "#" in text:
            raise InvalidOriginError(
                "la requête et le fragment sont refusés : seule l'origine compte"
            )
        if parts.path not in ("", "/"):
            raise InvalidOriginError(
                "le chemin est refusé : seule l'origine (schéma, hôte, port) compte"
            )
        if port == 0:
            raise InvalidOriginError("le port 0 est invalide")
        if not hostname:
            raise InvalidOriginError("l'hôte est vide")
        return cls(
            scheme, _normalize_host(hostname), _DEFAULT_PORTS[scheme] if port is None else port
        )

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        suffix = "" if self.port == _DEFAULT_PORTS[self.scheme] else f":{self.port}"
        return f"{self.scheme}://{host}{suffix}"


def _normalize_host(hostname: str) -> str:
    if "%" in hostname:
        raise InvalidOriginError("les identifiants de zone IPv6 sont refusés")
    try:
        return ipaddress.ip_address(hostname).compressed
    except ValueError:
        pass
    host = hostname.lower()
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise InvalidOriginError("le nom d'hôte internationalisé est invalide") from None
    host = host.removesuffix(".")
    labels = host.split(".")
    if not host or len(host) > 253 or not all(_LABEL.fullmatch(label) for label in labels):
        raise InvalidOriginError("le nom d'hôte est invalide")
    if _NUMERIC_LABEL.fullmatch(labels[-1]):
        # « 127.1 », « 0x7f000001 » ou « 192.168.001.001 » : écritures d'adresses IP ambiguës,
        # interprétées différemment selon les résolveurs. Aucun domaine ne se termine ainsi.
        raise InvalidOriginError("l'adresse IP doit être écrite sous sa forme canonique")
    return host


@dataclass(frozen=True, slots=True)
class Challenge:
    """Défi conservé sur le disque : ne contient que le hachage du jeton."""

    origin: Origin
    token_sha256: str
    created_at: datetime
    expires_at: datetime

    @property
    def fingerprint(self) -> str:
        """Empreinte courte, sans valeur pour un attaquant : retrouve le défi d'une preuve."""
        return self.token_sha256[:FINGERPRINT_LENGTH]

    def is_expired(self, now: datetime) -> bool:
        return now >= self.expires_at


@dataclass(frozen=True, slots=True)
class IssuedChallenge:
    """Défi qui vient d'être créé, avec son jeton en clair : à afficher une fois seulement."""

    challenge: Challenge
    token: str = field(repr=False)
    replaced: bool = False


_AUTHORITY = object()


@dataclass(frozen=True, slots=True)
class OwnershipProof:
    """Preuve de contrôle d'une cible : la capacité qui autorisera les sondes actives.

    Elle ne peut être créée que par la vérification de propriété (``safety.verification``).
    Aucune fonction publique n'en fabrique : sans l'autorité interne, la construire échoue. Les
    adresses épinglées sont celles validées au moment de la preuve : les sondes ne se
    connecteront qu'à elles, sans nouvelle résolution DNS.
    """

    origin: Origin
    method: OwnershipMethod
    verified_at: datetime
    expires_at: datetime
    #: Empreinte courte du défi ; None pour l'exemption loopback, qui n'a pas de défi.
    fingerprint: str | None
    pinned_addresses: tuple[str, ...]
    authority: object = field(repr=False, compare=False, default=None)

    def __post_init__(self) -> None:
        if self.authority is not _AUTHORITY:
            raise PermissionError(
                "Une preuve de propriété ne peut être créée que par la vérification."
            )
        exempt = self.method is OwnershipMethod.LOOPBACK
        valid_fingerprint = (
            self.fingerprint is None
            if exempt
            else self.fingerprint is not None and _FINGERPRINT.fullmatch(self.fingerprint)
        )
        if not valid_fingerprint or self.expires_at < self.verified_at or not self.pinned_addresses:
            raise ValueError("Preuve de propriété incohérente.")

    @property
    def status(self) -> str:
        """``loopback_exempt`` pour l'exemption du loopback, sinon ``verified``."""
        return "loopback_exempt" if self.method is OwnershipMethod.LOOPBACK else "verified"


def _grant(
    origin: Origin,
    method: OwnershipMethod,
    *,
    verified_at: datetime,
    expires_at: datetime,
    fingerprint: str | None,
    pinned_addresses: tuple[str, ...],
) -> OwnershipProof:
    """Délivre une preuve : réservé à ``safety.verification``, après une vérification réussie."""
    return OwnershipProof(
        origin=origin,
        method=method,
        verified_at=verified_at,
        expires_at=expires_at,
        fingerprint=fingerprint,
        pinned_addresses=pinned_addresses,
        authority=_AUTHORITY,
    )


def is_issued_by_verification(proof: object) -> bool:
    """Vrai seulement pour une vraie ``OwnershipProof`` délivrée par la vérification.

    Refuse les sous-classes, les objets qui imitent ses champs et les instances dont l'autorité
    a été remplacée après coup.
    """
    return type(proof) is OwnershipProof and proof.authority is _AUTHORITY


class ChallengeStore:
    """Fichier d'état des défis : lecture tolérante, écriture atomique, permissions restrictives."""

    def __init__(
        self,
        path: Path,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        token_factory: Callable[[], str] = lambda: secrets.token_urlsafe(32),
    ) -> None:
        self.path = path
        self._clock = clock
        self._token_factory = token_factory
        self.warnings: list[str] = []
        #: Vrai si le fichier écrit n'est lisible que par son propriétaire (garanti sous POSIX
        #: seulement ; jamais affirmé sous Windows).
        self.restricted_permissions = False

    def _now(self) -> datetime:
        return self._clock().astimezone(UTC).replace(microsecond=0)

    def get(self, origin: Origin) -> Challenge | None:
        """Défi valide (non expiré, intègre) de l'origine ; ne modifie jamais le disque."""
        self.warnings = []
        return self._load(self._now(), quarantine=False).get(origin)

    def issue(self, origin: Origin) -> IssuedChallenge:
        """Crée un défi de 24 h pour l'origine ; remplace un éventuel défi précédent."""
        self.warnings = []
        now = self._now()
        entries = self._load(now, quarantine=True)
        replaced = origin in entries
        token = self._token_factory()
        challenge = Challenge(
            origin=origin,
            token_sha256=hashlib.sha256(token.encode("utf-8")).hexdigest(),
            created_at=now,
            expires_at=now + CHALLENGE_TTL,
        )
        entries[origin] = challenge
        newest = sorted(entries.values(), key=lambda item: item.created_at, reverse=True)
        self._write(newest[:MAX_CHALLENGES])
        return IssuedChallenge(challenge, token, replaced)

    def _load(self, now: datetime, *, quarantine: bool) -> dict[Origin, Challenge]:
        try:
            raw = self.path.read_bytes()
        except FileNotFoundError:
            return {}
        except OSError as error:
            self.warnings.append(f"fichier d'état illisible ({error.strerror or error}) : ignoré")
            return {}
        document = _parse_document(raw)
        if document is None:
            self.warnings.append(
                self._set_aside() if quarantine else "fichier d'état corrompu : ignoré"
            )
            return {}
        entries: dict[Origin, Challenge] = {}
        rejected = 0
        for item in document:
            challenge = _decode_entry(item, now)
            if challenge is None:
                rejected += 1
            elif not challenge.is_expired(now):
                kept = entries.get(challenge.origin)
                if kept is None or kept.created_at < challenge.created_at:
                    entries[challenge.origin] = challenge
        if rejected:
            self.warnings.append(f"{rejected} entrée(s) invalide(s) ou falsifiée(s) ignorée(s)")
        return entries

    def _set_aside(self) -> str:
        """Met de côté un fichier d'état corrompu avant de le remplacer."""
        aside = self.path.with_name(self.path.name + ".corrupt")
        try:
            os.replace(self.path, aside)
        except OSError:
            return "fichier d'état corrompu : ignoré et remplacé"
        return f"fichier d'état corrompu : ignoré et mis de côté ({aside.name})"

    def _write(self, challenges: list[Challenge]) -> None:
        directory = self.path.parent
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        document = {
            "version": STATE_VERSION,
            "challenges": [_encode_entry(challenge) for challenge in challenges],
        }
        payload = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".challenges-", suffix=".tmp", dir=directory
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            with contextlib.suppress(OSError):
                temporary.chmod(0o600)
            os.replace(temporary, self.path)
        except BaseException:
            with contextlib.suppress(OSError):
                temporary.unlink()
            raise
        mode = self.path.stat().st_mode & 0o777
        self.restricted_permissions = os.name == "posix" and mode & 0o077 == 0


def _parse_document(raw: bytes) -> list[Any] | None:
    if len(raw) > MAX_STATE_BYTES:
        return None
    try:
        document = json.loads(raw.decode("utf-8"))
    except ValueError:  # JSON invalide ou UTF-8 invalide
        return None
    if (
        not isinstance(document, dict)
        or document.get("version") != STATE_VERSION
        or not isinstance(document.get("challenges"), list)
    ):
        return None
    challenges: list[Any] = document["challenges"]
    return challenges


def _format(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime(_TIMESTAMP_FORMAT)


def _encode_entry(challenge: Challenge) -> dict[str, str]:
    return {
        "origin": str(challenge.origin),
        "token_sha256": challenge.token_sha256,
        "created_at": _format(challenge.created_at),
        "expires_at": _format(challenge.expires_at),
    }


def _decode_entry(item: object, now: datetime) -> Challenge | None:
    """Relit une entrée ; None si elle est mal formée ou incohérente (donc suspecte)."""
    if not isinstance(item, dict) or set(item) != _ENTRY_KEYS:
        return None
    if not all(isinstance(value, str) for value in item.values()):
        return None
    try:
        origin = Origin.parse(item["origin"])
        created = datetime.strptime(item["created_at"], _TIMESTAMP_FORMAT).replace(tzinfo=UTC)
        expires = datetime.strptime(item["expires_at"], _TIMESTAMP_FORMAT).replace(tzinfo=UTC)
    except ValueError:  # InvalidOriginError en est une sous-classe
        return None
    return (
        Challenge(origin, item["token_sha256"], created, expires)
        if str(origin) == item["origin"]
        and _SHA256.fullmatch(item["token_sha256"])
        and expires == created + CHALLENGE_TTL  # une expiration prolongée à la main est refusée
        and created <= now + _CLOCK_SKEW  # une date de création dans le futur est suspecte
        else None
    )
