from typing import Any, Self

import httpx

from patchwork.cve.cache import SQLiteCache


class PublicDataClient:
    origin = ""
    source = ""
    ttl_seconds = 86_400

    def __init__(
        self,
        cache: SQLiteCache,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.cache = cache
        self._client = httpx.AsyncClient(
            base_url=self.origin,
            headers=headers,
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

    async def _get_object(self, path: str, params: dict[str, str]) -> dict[str, Any]:
        key = str(httpx.URL(path, params=params))
        cached = self.cache.get(self.source, key, ttl_seconds=self.ttl_seconds)
        if cached is not None:
            return self._decode_object(cached)
        response = await self._client.get(path, params=params)
        if response.status_code != 200:
            raise httpx.HTTPError(f"{self.source} a répondu HTTP {response.status_code}.")
        self.cache.set(self.source, key, response.text)
        return self._decode_object(response.text)

    @staticmethod
    def _decode_object(payload: str) -> dict[str, Any]:
        import json

        value = json.loads(payload)
        if not isinstance(value, dict):
            raise ValueError("Réponse JSON inattendue de la source publique.")
        return value
