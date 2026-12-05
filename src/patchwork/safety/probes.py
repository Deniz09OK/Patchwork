"""Sondes actives : catalogue fermé de trois requêtes, pour une cible dont le contrôle est prouvé.

Le client ne s'obtient qu'à partir d'une ``OwnershipProof`` délivrée par la vérification de
propriété, et ne s'utilise que par identifiant (``ProbeId``) : aucune méthode n'accepte une URL, un
chemin ou un paramètre. Chaque sonde est un GET sans query string ; aucune redirection n'est suivie.

Garanties : les requêtes ne se connectent qu'aux adresses épinglées par la preuve (aucune nouvelle
résolution DNS) ; les adresses non publiques exigent toujours ``allow_private`` (l'exemption
loopback de la vérification ne s'étend pas aux sondes) ; HTTPS est obligatoire pour un hôte public ;
le corps est lu en mémoire, coupé à 4 Kio, et n'est jamais écrit sur disque ; au plus 12 requêtes
en tout, nouvelles tentatives comprises ; après une limitation de débit, des erreurs répétées, un
budget ou une durée épuisés, toute sonde suivante est refusée. Ce module n'interprète pas les
réponses.
"""

import asyncio
import ipaddress
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from types import MappingProxyType, TracebackType

import httpx

from patchwork.config import ScanLimits
from patchwork.safety.client import TargetClient
from patchwork.safety.errors import (
    ExpiredProofError,
    InvalidProofError,
    InvalidTargetError,
    ProbesHaltedError,
    TargetSafetyError,
    UnknownProbeError,
)
from patchwork.safety.ownership import OwnershipProof, is_issued_by_verification
from patchwork.safety.policy import TargetPolicy
from patchwork.safety.verification import PinnedResolver

MAX_PROBE_REQUESTS = 12
PROBE_BODY_LIMIT_BYTES = 4096


class ProbeId(StrEnum):
    """Les seules sondes possibles. Ajouter une sonde exige de modifier ce catalogue."""

    GIT_HEAD = "git-head"
    SERVER_STATUS = "server-status"
    DIRECTORY_LISTING = "directory-listing"


#: Catalogue fermé : identifiant -> chemin fixe, sans query string.
PROBE_PATHS: Mapping[ProbeId, str] = MappingProxyType(
    {
        ProbeId.GIT_HEAD: "/.git/HEAD",
        ProbeId.SERVER_STATUS: "/server-status",
        ProbeId.DIRECTORY_LISTING: "/",
    }
)


@dataclass(frozen=True, slots=True)
class ProbeResponse:
    """Réponse brute d'une sonde, non interprétée. ``content`` fait 4 Kio au plus."""

    probe_id: ProbeId
    status_code: int
    headers: httpx.Headers
    content: bytes
    truncated: bool


class ActiveProbeClient:
    def __init__(
        self,
        proof: OwnershipProof,
        *,
        allow_private: bool = False,
        limits: ScanLimits | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        monotonic: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if not is_issued_by_verification(proof):
            raise InvalidProofError(
                "Une preuve de propriété délivrée par la vérification est requise."
            )
        self._proof = proof
        self._clock = clock
        self._check_proof()
        addresses = proof.pinned_addresses
        # Les adresses non publiques exigent allow_private, même après l'exemption loopback.
        TargetPolicy(allow_private=allow_private).validate_addresses(proof.origin.host, addresses)
        if proof.origin.scheme != "https" and any(
            ipaddress.ip_address(address).is_global for address in addresses
        ):
            raise InvalidTargetError("HTTPS est obligatoire pour sonder un hôte public.")

        base = ScanLimits() if limits is None else limits
        self._halted = False
        self._client = TargetClient(
            limits=base.model_copy(update={"max_response_bytes": PROBE_BODY_LIMIT_BYTES}),
            allow_private=allow_private,
            resolver=PinnedResolver(addresses),
            transport=transport,
            max_requests=MAX_PROBE_REQUESTS,
            clock=monotonic,
            sleeper=sleeper,
        )

    async def __aenter__(self) -> "ActiveProbeClient":
        await self._client.__aenter__()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    def _check_proof(self) -> None:
        if self._clock().astimezone(UTC) >= self._proof.expires_at:
            raise ExpiredProofError("La preuve de propriété a expiré : relancer la vérification.")

    async def probe(self, probe_id: ProbeId) -> ProbeResponse:
        """Envoie la sonde du catalogue et renvoie la réponse brute, sans l'interpréter."""
        if not isinstance(probe_id, ProbeId):
            raise UnknownProbeError(
                "Sonde inconnue : seul un identifiant du catalogue est accepté."
            )
        if self._halted:
            raise ProbesHaltedError("Les sondes ont été arrêtées : aucune requête supplémentaire.")
        self._check_proof()
        url = f"{self._proof.origin}{PROBE_PATHS[probe_id]}"
        try:
            response = await self._client.get(url, follow_redirects=False, truncate=True)
        except (TargetSafetyError, httpx.HTTPError, TimeoutError):
            self._halted = True
            raise
        return ProbeResponse(
            probe_id=probe_id,
            status_code=response.status_code,
            headers=response.headers,
            content=response.content,
            truncated=response.truncated,
        )
