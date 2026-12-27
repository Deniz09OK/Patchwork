import asyncio
import json
import random
import time
import zlib
from collections.abc import Awaitable, Callable
from typing import Any, Self

import httpx

from patchwork.cve.cache import SQLiteCache
from patchwork.cve.errors import PublicDataError
from patchwork.response_body import (
    ACCEPTED_ENCODINGS,
    READ_COMPRESSIONS,
    UnfinishedBodyError,
    compression_layers,
    read_body,
)
from patchwork.retry_after import parse_retry_after

MAX_ATTEMPTS = 4
INITIAL_BACKOFF_SECONDS = 1.0
MAX_DELAY_SECONDS = 30.0
TOO_MANY_REQUESTS = 429


class RequestSpacer:
    """Impose un intervalle minimal entre deux requêtes réseau vers une même source."""

    def __init__(
        self,
        min_interval_seconds: float,
        *,
        clock: Callable[[], float],
        sleeper: Callable[[float], Awaitable[None]],
    ) -> None:
        self._interval = min_interval_seconds
        self._clock = clock
        self._sleeper = sleeper
        self._next_slot = 0.0
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        if self._interval <= 0:
            return
        async with self._lock:
            now = self._clock()
            start = max(now, self._next_slot)
            self._next_slot = start + self._interval
            delay = start - now
        if delay > 0:
            await self._sleeper(delay)


class PublicDataClient:
    origin = ""
    source = ""
    ttl_seconds = 86_400
    min_interval_seconds = 0.0
    # Taille maximale d'une réponse, en octets décodés (après décompression). Chaque source fixe la
    # sienne d'après des tailles mesurées ; cette valeur n'est qu'un filet pour une source nouvelle.
    max_response_bytes = 1_048_576

    def __init__(
        self,
        cache: SQLiteCache,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        headers: dict[str, str] | None = None,
        min_interval_seconds: float | None = None,
        allow_stale: bool = False,
        sleeper: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
        jitter: Callable[[], float] = random.random,
    ) -> None:
        self.cache = cache
        self.allow_stale = allow_stale
        # Plus ancienne date de récupération parmi les données périmées servies (None = aucune).
        self.stale_since: float | None = None
        self._sleeper = sleeper
        self._jitter = jitter
        interval = (
            self.min_interval_seconds if min_interval_seconds is None else min_interval_seconds
        )
        self._spacer = RequestSpacer(interval, clock=clock, sleeper=sleeper)
        self._outage: PublicDataError | None = None
        self._client = httpx.AsyncClient(
            base_url=self.origin,
            headers={"Accept-Encoding": ACCEPTED_ENCODINGS, **(headers or {})},
            timeout=30,
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        )

    async def __aenter__(self) -> Self:
        await self._client.__aenter__()
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _get_object(
        self,
        path: str,
        params: dict[str, str],
        *,
        check: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Objet JSON de la source, du cache frais sinon du réseau.

        ``check`` valide le contenu (il lève ``PublicDataError``) avant toute mise en cache : une
        réponse refusée n'est jamais conservée, ni servie plus tard depuis le cache.
        """
        key = str(httpx.URL(path, params=params))
        cached = self.cache.get(self.source, key, ttl_seconds=self.ttl_seconds)
        if cached is not None:
            try:
                return self._decode_object(cached, check)
            except PublicDataError:
                pass  # entrée illisible : on retente la source
        try:
            text = await self._fetch(path, params)
            value = self._decode_object(text, check)
        except PublicDataError as error:
            return self._stale_or_raise(key, error, check)
        self.cache.set(self.source, key, text)
        return value

    def _stale_or_raise(
        self,
        key: str,
        error: PublicDataError,
        check: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        if not self.allow_stale:
            raise error
        entry = self.cache.get_entry(self.source, key)
        if entry is None:
            raise error
        try:
            value = self._decode_object(entry.payload, check)
        except PublicDataError:
            raise error from None
        if self.stale_since is None or entry.fetched_at < self.stale_since:
            self.stale_since = entry.fetched_at
        return value

    async def _fetch(self, path: str, params: dict[str, str]) -> str:
        if self._outage is not None:
            # La source a déjà épuisé ses tentatives pendant ce scan : ne pas la marteler.
            raise self._outage
        failure: PublicDataError | None = None
        for attempt in range(1, MAX_ATTEMPTS + 1):
            await self._spacer.wait()
            retry_after: float | None = None
            try:
                # Lecture en flux : le corps n'est jamais chargé en entier avant d'être borné.
                async with self._client.stream("GET", path, params=params) as response:
                    if response.status_code == httpx.codes.OK:
                        return await self._read_bounded(response)
                    failure = PublicDataError(
                        f"{self.source} answered HTTP {response.status_code}.",
                        source=self.source,
                    )
                    if not _is_retryable(response.status_code):
                        raise failure
                    retry_after = parse_retry_after(response.headers.get("retry-after"))
            except httpx.TransportError as error:
                failure = PublicDataError(
                    f"{self.source} is unreachable ({type(error).__name__}).",
                    source=self.source,
                )
            except httpx.DecodingError as error:
                # DecodingError n'est pas une TransportError (httpx : RequestError). Un corps
                # compressé corrompu est une réponse invalide : source indisponible pour cette
                # requête, sans nouvelle tentative et sans mise en cache.
                raise PublicDataError(
                    f"{self.source} returned an unreadable body ({type(error).__name__}).",
                    source=self.source,
                ) from error
            if attempt == MAX_ATTEMPTS:
                break
            delay = self._retry_delay(attempt, retry_after)
            if delay is None:
                break
            await self._sleeper(delay)
        assert failure is not None
        self._outage = failure
        raise failure

    async def _read_bounded(self, response: httpx.Response) -> str:
        """Corps de la réponse, lu en flux et refusé dès qu'il dépasse ``max_response_bytes``.

        La taille compte les octets décodés (une réponse compressée ne contourne pas le plafond) ;
        un ``Content-Length`` déjà au-dessus du plafond, ou un corps compressé plusieurs fois ou
        dans un autre format que gzip et deflate, est refusé sans lire le corps. Un corps compressé
        coupé avant la fin est illisible. Le refus est une ``PublicDataError`` : il suit le même
        chemin qu'une panne réseau (donnée périmée autorisée par ``allow_stale``), n'est jamais
        réessayé ni mis en cache, et ne bloque pas la source pour les requêtes suivantes.
        """
        limit = self.max_response_bytes
        announced = _announced_length(response)
        if announced is not None and announced > limit:
            raise PublicDataError(
                f"{self.source} returned a response that is too large: {announced} bytes "
                f"announced, limit of {limit} bytes.",
                source=self.source,
            )
        layers = compression_layers(response.headers.get_list("content-encoding"))
        if len(layers) > 1:
            raise PublicDataError(
                f"{self.source} returned a body that is compressed more than once.",
                source=self.source,
            )
        compression = layers[0] if layers else None
        if compression is not None and compression not in READ_COMPRESSIONS:
            raise PublicDataError(
                f"{self.source} returned a body that is compressed with {compression}, which "
                "Patchwork does not read.",
                source=self.source,
            )
        assert isinstance(response.stream, httpx.AsyncByteStream)
        try:
            body, cut = await read_body(response.stream, compression, limit)
        except (zlib.error, UnfinishedBodyError) as error:
            raise httpx.DecodingError("Invalid compressed data.") from error
        if cut:
            raise PublicDataError(
                f"{self.source} returned a response that is too large (limit: {limit} bytes).",
                source=self.source,
            )
        # JSON is in UTF-8 whatever the charset of the header says (RFC 8259, section 11).
        return body.decode("utf-8", errors="replace")

    def _retry_delay(self, attempt: int, retry_after: float | None) -> float | None:
        """Délai avant la tentative suivante, ou None si Retry-After dépasse le plafond."""
        base: float = min(MAX_DELAY_SECONDS, INITIAL_BACKOFF_SECONDS * float(2 ** (attempt - 1)))
        backoff = base * (0.5 + 0.5 * self._jitter())
        if retry_after is None:
            return backoff
        if retry_after > MAX_DELAY_SECONDS:
            return None
        return max(retry_after, backoff)

    def _decode_object(
        self, payload: str, check: Callable[[dict[str, Any]], None] | None = None
    ) -> dict[str, Any]:
        try:
            value = json.loads(payload)
        except (ValueError, RecursionError) as error:  # not JSON, or nested without end
            raise PublicDataError(
                f"{self.source} returned an invalid JSON response.", source=self.source
            ) from error
        if not isinstance(value, dict):
            raise PublicDataError(
                f"{self.source} returned an unexpected JSON response.", source=self.source
            )
        if check is not None:
            check(value)
        return value


def _is_retryable(status_code: int) -> bool:
    return status_code == TOO_MANY_REQUESTS or status_code >= 500


def _announced_length(response: httpx.Response) -> int | None:
    """Content-Length annoncé, ou None s'il est absent ou invalide (le flux reste borné)."""
    value = response.headers.get("content-length")
    if value is None:
        return None
    value = value.strip()
    # No size has more than 20 digits, and int() refuses more than 4300 of them.
    return int(value) if value.isascii() and value.isdigit() and len(value) <= 20 else None
