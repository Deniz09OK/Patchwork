import asyncio
import ipaddress
import socket
from collections.abc import Iterable

import httpx

from patchwork.safety.errors import (
    AlwaysBlockedAddressError,
    InvalidTargetError,
    NonPublicAddressError,
    OtherOriginError,
    RedirectPolicyError,
)
from patchwork.safety.ownership import Origin

DEFAULT_PORTS = {"http": 80, "https": 443}
ALLOWED_SCHEMES = frozenset(DEFAULT_PORTS)

# Plages interdites, ajoutées à ``is_global`` : la décision ne dépend plus de la version de Python
# (le résultat de ``is_global`` a changé entre les versions de la bibliothèque standard).
FORBIDDEN_IPV4_NETWORKS = tuple(
    ipaddress.IPv4Network(network)
    for network in (
        "0.0.0.0/8",  # « ce réseau » (RFC 1122)
        "10.0.0.0/8",  # privé (RFC 1918)
        "100.64.0.0/10",  # CGNAT (RFC 6598)
        "127.0.0.0/8",  # bouclage (RFC 1122)
        "169.254.0.0/16",  # lien local, métadonnées cloud (RFC 3927)
        "172.16.0.0/12",  # privé (RFC 1918)
        "192.0.0.0/24",  # protocole IETF (RFC 6890)
        "192.0.2.0/24",  # documentation TEST-NET-1 (RFC 5737)
        "192.88.99.0/24",  # relais 6to4 retiré (RFC 7526)
        "192.168.0.0/16",  # privé (RFC 1918)
        "198.18.0.0/15",  # tests de performance (RFC 2544)
        "198.51.100.0/24",  # documentation TEST-NET-2 (RFC 5737)
        "203.0.113.0/24",  # documentation TEST-NET-3 (RFC 5737)
        "224.0.0.0/4",  # multicast (RFC 5771)
        "240.0.0.0/4",  # réservé, dont 255.255.255.255 (RFC 1112)
    )
)
FORBIDDEN_IPV6_NETWORKS = tuple(
    ipaddress.IPv6Network(network)
    for network in (
        "::/128",  # non spécifiée (RFC 4291)
        "::1/128",  # bouclage (RFC 4291)
        "::/96",  # IPv4-compatible, obsolète (RFC 4291 §2.5.5.1)
        "::ffff:0:0:0/96",  # IPv4 traduite, obsolète (RFC 2765) : refusée en bloc
        "64:ff9b:1::/48",  # NAT64 à usage local (RFC 8215)
        "100::/64",  # préfixe de rejet (RFC 6666)
        "2001:db8::/32",  # documentation (RFC 3849)
        "fc00::/7",  # adresses locales uniques (RFC 4193)
        "fe80::/10",  # lien local (RFC 4291)
        "fec0::/10",  # site-local, obsolète (RFC 3879)
        "ff00::/8",  # multicast (RFC 4291)
        "2002::/16",  # 6to4, retiré (RFC 3056, RFC 7526) : refusé en bloc
        "2001::/32",  # Teredo (RFC 4380) : refusé en bloc
        "2001:2::/48",  # tests de performance (RFC 5180)
        "2001:10::/28",  # ORCHID, obsolète (RFC 4843)
        "3fff::/20",  # documentation (RFC 9637)
        "5f00::/16",  # identifiants de segment SRv6 (RFC 9602)
    )
)
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")  # RFC 6052
_IPV4_COMPATIBLE = ipaddress.IPv6Network("::/96")  # obsolète (RFC 4291 §2.5.5.1)

# Plages toujours interdites, MÊME avec ``--allow-private`` : sans usage légitime pour un scan web,
# ce sont des cibles classiques de SSRF (métadonnées cloud en tête). ``allow_private`` ne sert qu'à
# un labo local (bouclage, 10/8, 192.168/16...). Source unique : ``TargetPolicy.validate_addresses``
# l'applique pour le scan, ``patchwork verify`` et les sondes, et aucune option ne la contourne.
ALWAYS_BLOCKED: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = tuple(
    ipaddress.ip_network(network)
    for network in (
        "0.0.0.0/8",  # « ce réseau » (RFC 1122)
        "169.254.0.0/16",  # lien local, métadonnées cloud (RFC 3927)
        "224.0.0.0/4",  # multicast (RFC 5771)
        "240.0.0.0/4",  # réservé, dont la diffusion limitée 255.255.255.255 (RFC 1112)
        "::/128",  # non spécifiée (RFC 4291)
        "fe80::/10",  # lien local (RFC 4291)
        "ff00::/8",  # multicast (RFC 4291)
        "2001::/32",  # Teredo (RFC 4380) : tunnel obsolète, refusé en bloc
        "::ffff:0:0:0/96",  # IPv4 traduite (RFC 2765) : obsolète, refusée en bloc
        "64:ff9b:1::/48",  # NAT64 à usage local (RFC 8215) : refusé en bloc
        # Métadonnées cloud hors du lien local. L'adresse seule : le reste de ces plages sert à des
        # réseaux privés (Tailscale dans 100.64.0.0/10, réseaux locaux dans fd00::/8).
        "fd00:ec2::254/128",  # AWS
        "fd20:ce::254/128",  # Google Cloud (its documentation)
        "100.100.100.200/32",  # Alibaba Cloud
        "192.0.0.192/32",  # Oracle Cloud
        "fd00:c1::a9fe:a9fe/128",  # Oracle Cloud (code of cloud-init)
        "fd00:42::42/128",  # Scaleway (code of cloud-init)
    )
)


def _embedded_ipv4(address: ipaddress.IPv6Address) -> tuple[ipaddress.IPv4Address, ...] | None:
    """IPv4 portées par une adresse IPv6 encapsulée, ou None si elle n'en encapsule pas.

    Formes : IPv4 mappée (RFC 4291) et préfixe NAT64 bien connu 64:ff9b::/96 (RFC 6052, 32 derniers
    bits). 6to4 et Teredo ne sont pas revalidés : ils sont refusés en bloc (plages interdites ;
    Teredo l'est aussi avec ``--allow-private``, voir ``ALWAYS_BLOCKED``).
    """
    if address.ipv4_mapped is not None:
        return (address.ipv4_mapped,)
    if address in _NAT64_WELL_KNOWN:
        return (ipaddress.IPv4Address(int(address) & 0xFFFFFFFF),)
    return None


def _encapsulated_ipv4(address: ipaddress.IPv6Address) -> tuple[ipaddress.IPv4Address, ...]:
    """IPv4 que porte une adresse IPv6 : mappée, NAT64, 6to4 ou IPv4-compatible (``::1`` exclue)."""
    found = list(_embedded_ipv4(address) or ())
    if address.sixtofour is not None:
        found.append(address.sixtofour)
    if address in _IPV4_COMPATIBLE and int(address) > 1:
        found.append(ipaddress.IPv4Address(int(address) & 0xFFFFFFFF))
    return tuple(found)


def always_blocked_network(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """Plage de ``ALWAYS_BLOCKED`` qui contient l'adresse, y compris encapsulée en IPv6, ou None."""
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [address]
    if isinstance(address, ipaddress.IPv6Address):
        candidates.extend(_encapsulated_ipv4(address))
    for candidate in candidates:
        for network in ALWAYS_BLOCKED:
            if candidate in network:
                return network
    return None


def is_public_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Vrai si l'adresse est publique.

    Les plages interdites ci-dessus passent d'abord, et un identifiant de zone est refusé. Pour une
    IPv4 mappée ou un NAT64 64:ff9b::/96, la décision porte sur l'IPv4 embarquée (mêmes règles
    IPv4), pas sur ``is_global`` de l'enveloppe, dont le résultat varie selon la version de Python.
    Sinon, l'adresse doit être ``is_global`` ET hors des plages interdites.
    """
    if isinstance(address, ipaddress.IPv4Address):
        return address.is_global and not any(
            address in network for network in FORBIDDEN_IPV4_NETWORKS
        )
    if address.scope_id is not None:
        return False
    if any(address in network for network in FORBIDDEN_IPV6_NETWORKS):
        return False
    embedded = _embedded_ipv4(address)
    if embedded is not None:
        return all(is_public_address(item) for item in embedded)
    return address.is_global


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
        except (socket.gaierror, UnicodeError) as error:  # unknown, or not a host name for the DNS
            raise InvalidTargetError(f"Cannot resolve the host {host!r}.") from error

        # typeshed type l'hôte d'une sockaddr en ``str | int`` : pour TCP c'est toujours un ``str``.
        addresses = tuple(dict.fromkeys(str(result[4][0]) for result in results))
        if not addresses:
            raise InvalidTargetError(f"No address found for the host {host!r}.")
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
            raise InvalidTargetError("The target URL is invalid.") from error

        if scheme not in ALLOWED_SCHEMES:
            raise InvalidTargetError("The address must start with http:// or https://.")
        if not host:
            raise InvalidTargetError("The target URL must contain a host name.")
        if username or password:
            raise InvalidTargetError("Credentials in the target URL are forbidden.")
        if url.port is not None and not 1 <= url.port <= 65535:
            raise InvalidTargetError("The port of the target URL must be between 1 and 65535.")
        return url

    async def resolve_addresses(self, url: httpx.URL) -> tuple[str, ...]:
        """Every address of the host, validated: a single forbidden one refuses them all."""
        addresses = await self.resolver.resolve(url.host, effective_port(url))
        self.validate_addresses(url.host, addresses)
        return addresses

    def validate_addresses(self, host: str, addresses: Iterable[str]) -> None:
        checked = tuple(addresses)
        if not checked:
            raise InvalidTargetError(f"No address found for the host {host!r}.")

        for address in checked:
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError as error:
                raise InvalidTargetError(f"Invalid IP address for the host {host!r}.") from error
            blocked = always_blocked_network(parsed)
            if blocked is not None:
                raise AlwaysBlockedAddressError(
                    f"The host {host!r} resolves to the non-public address {address!r} "
                    f"(range {blocked}, always forbidden): "
                    "--allow-private does not lift this block."
                )
            if not self.allow_private and not is_public_address(parsed):
                raise NonPublicAddressError(
                    f"The host {host!r} resolves to the non-public address {address!r}."
                )

    def validate_redirect(self, current: httpx.URL, location: str) -> httpx.URL:
        try:
            target = self.validate_url(current.join(location))
            if origin(current) == origin(target):
                return target
            # The message gives the origin to scan, and nothing after it. The host is written by the
            # target: anything else than a host name could be run by the shell of the reader.
            destination = f"{target.scheme}://{target.netloc.decode('ascii')}"
            Origin.parse(destination)
        except (InvalidTargetError, httpx.InvalidURL, ValueError) as error:
            raise RedirectPolicyError("The redirect contains an invalid URL.") from error

        reminder = (
            "" if target.host == current.host else " You need an authorization for this host."
        )
        raise OtherOriginError(
            "The target redirects to another origin, which Patchwork does not follow. "
            f"To read this page, scan {destination} instead.{reminder}"
        )


def effective_port(url: httpx.URL) -> int:
    port = url.port
    if port is not None:
        return port
    try:
        return DEFAULT_PORTS[url.scheme]
    except KeyError as error:
        raise InvalidTargetError("The address must start with http:// or https://.") from error


def origin(url: httpx.URL) -> tuple[str, str, int]:
    return url.scheme.lower(), url.host.lower(), effective_port(url)


def host_header(url: httpx.URL) -> str:
    host = f"[{url.host}]" if ":" in url.host else url.host
    if url.port is None:
        return host
    return f"{host}:{url.port}"
