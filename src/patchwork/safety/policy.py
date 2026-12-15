import asyncio
import ipaddress
import socket
from collections.abc import Iterable

import httpx

from patchwork.safety.errors import InvalidTargetError, NonPublicAddressError, RedirectPolicyError

DEFAULT_PORTS = {"http": 80, "https": 443}
ALLOWED_SCHEMES = frozenset(DEFAULT_PORTS)


class HostResolver:
    async def resolve(self, host: str, port: int) -> tuple[str, ...]:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            return (host,)

        loop = asyncio.get_running_loop()
        try:
            results = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as error:
            raise InvalidTargetError(f"Impossible de résoudre l'hôte {host!r}.") from error

        addresses = tuple(dict.fromkeys(result[4][0] for result in results))
        if not addresses:
            raise InvalidTargetError(f"Aucune adresse trouvée pour l'hôte {host!r}.")
        return addresses


class TargetPolicy:
    def __init__(
        self, *, allow_private: bool = False, resolver: HostResolver | None = None
    ) -> None:
        self.allow_private = allow_private
        self.resolver = HostResolver() if resolver is None else resolver

    def validate_url(self, value: str | httpx.URL) -> httpx.URL:
        try:
            url = value if isinstance(value, httpx.URL) else httpx.URL(value)
            scheme = url.scheme.lower()
            host = url.host
            username = url.username
            password = url.password
        except (TypeError, ValueError, httpx.InvalidURL) as error:
            raise InvalidTargetError("L'URL de la cible est invalide.") from error

        if scheme not in ALLOWED_SCHEMES:
            raise InvalidTargetError("Seules les URL HTTP et HTTPS sont autorisées.")
        if not host:
            raise InvalidTargetError("L'URL de la cible doit contenir un nom d'hôte.")
        if username or password:
            raise InvalidTargetError("Les identifiants dans l'URL de la cible sont interdits.")
        return url

    async def resolve_public_address(self, url: httpx.URL) -> str:
        host = url.host
        port = effective_port(url)
        addresses = await self.resolver.resolve(host, port)
        self.validate_addresses(host, addresses)
        return addresses[0]

    def validate_addresses(self, host: str, addresses: Iterable[str]) -> None:
        checked = tuple(addresses)
        if not checked:
            raise InvalidTargetError(f"Aucune adresse trouvée pour l'hôte {host!r}.")

        for address in checked:
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError as error:
                raise InvalidTargetError(f"Adresse IP invalide pour l'hôte {host!r}.") from error
            if not self.allow_private and not parsed.is_global:
                raise NonPublicAddressError(
                    f"L'hôte {host!r} résout vers l'adresse non publique {address!r}."
                )

    def validate_redirect(self, current: httpx.URL, location: str) -> httpx.URL:
        try:
            target = self.validate_url(current.join(location))
        except (InvalidTargetError, httpx.InvalidURL, ValueError) as error:
            raise RedirectPolicyError("La redirection contient une URL invalide.") from error

        if origin(current) != origin(target):
            raise RedirectPolicyError("La redirection vers une autre origine est interdite.")
        return target


def effective_port(url: httpx.URL) -> int:
    port = url.port
    if port is not None:
        return port
    try:
        return DEFAULT_PORTS[url.scheme]
    except KeyError as error:
        raise InvalidTargetError("Seules les URL HTTP et HTTPS sont autorisées.") from error


def origin(url: httpx.URL) -> tuple[str, str, int]:
    return url.scheme.lower(), url.host.lower(), effective_port(url)


def host_header(url: httpx.URL) -> str:
    host = f"[{url.host}]" if ":" in url.host else url.host
    if url.port is None:
        return host
    return f"{host}:{url.port}"
