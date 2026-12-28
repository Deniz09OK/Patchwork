import asyncio
import ipaddress
import socket

import httpx
import pytest

from patchwork.safety.errors import InvalidTargetError, NonPublicAddressError, RedirectPolicyError
from patchwork.safety.policy import (
    HostResolver,
    TargetPolicy,
    effective_port,
    host_header,
    is_public_address,
    origin,
)


@pytest.mark.asyncio
async def test_literal_ip_does_not_require_dns() -> None:
    assert await HostResolver().resolve("127.0.0.1", 80) == ("127.0.0.1",)


@pytest.mark.asyncio
async def test_hostname_resolution_returns_unique_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Loop:
        async def getaddrinfo(self, host: str, port: int, *, type: int) -> list[tuple[object, ...]]:
            assert (host, port, type) == ("example.com", 443, socket.SOCK_STREAM)
            return [
                (None, None, None, None, ("93.184.216.34", port)),
                (None, None, None, None, ("93.184.216.34", port)),
            ]

    monkeypatch.setattr(asyncio, "get_running_loop", lambda: Loop())
    assert await HostResolver().resolve("example.com", 443) == ("93.184.216.34",)


@pytest.mark.asyncio
@pytest.mark.parametrize("results", [[], "error"])
async def test_hostname_resolution_errors(
    monkeypatch: pytest.MonkeyPatch, results: list[object] | str
) -> None:
    class Loop:
        async def getaddrinfo(self, host: str, port: int, *, type: int) -> list[object]:
            if results == "error":
                raise socket.gaierror("not found")
            return []

    monkeypatch.setattr(asyncio, "get_running_loop", lambda: Loop())
    with pytest.raises(InvalidTargetError):
        await HostResolver().resolve("example.com", 443)


@pytest.mark.asyncio
@pytest.mark.parametrize("host", ["a" * 64 + ".example", "a..example"])
async def test_a_name_that_is_not_a_host_name_is_not_resolved(host: str) -> None:
    with pytest.raises(InvalidTargetError, match="Cannot resolve the host"):
        await HostResolver().resolve(host, 443)


def test_default_policy_and_origin_helpers() -> None:
    policy = TargetPolicy()
    url = httpx.URL("https://example.com:8443/path")

    assert policy.allow_private is False
    assert origin(url) == ("https", "example.com", 8443)
    assert effective_port(httpx.URL("http://example.com")) == 80
    assert host_header(url) == "example.com:8443"
    assert host_header(httpx.URL("http://[::1]")) == "[::1]"


@pytest.mark.parametrize("port", [0, 65536, 99999])
@pytest.mark.parametrize("host", ["example.com", "127.0.0.1", "[::1]"])
def test_a_port_that_does_not_exist_is_refused(host: str, port: int) -> None:
    url = f"http://{host}:{port}/"

    for value in (url, httpx.URL(url)):
        with pytest.raises(InvalidTargetError, match="port .* between 1 and 65535"):
            TargetPolicy(allow_private=True).validate_url(value)


@pytest.mark.parametrize("port", ["", ":", ":1", ":80", ":65535"])
def test_every_port_that_exists_is_accepted(port: str) -> None:
    assert TargetPolicy().validate_url(f"http://example.com{port}/").host == "example.com"


def test_effective_port_rejects_an_unknown_scheme() -> None:
    with pytest.raises(InvalidTargetError):
        effective_port(httpx.URL("ftp://example.com"))


def test_redirect_validation_rejects_invalid_credentials() -> None:
    policy = TargetPolicy()
    with pytest.raises(RedirectPolicyError):
        policy.validate_redirect(
            httpx.URL("https://example.com"),
            "https://user:password@example.com/private",
        )


# --- Classification explicite des adresses (indépendante de la version de Python) ---------------


def _teredo(server: str, client: str) -> str:
    """Adresse Teredo (2001::/32) : serveur en clair, client inversé bit à bit (RFC 4380)."""
    packed = (
        bytes([0x20, 0x01, 0, 0])
        + ipaddress.IPv4Address(server).packed
        + b"\x00\x00\x00\x00"
        + bytes(byte ^ 0xFF for byte in ipaddress.IPv4Address(client).packed)
    )
    return str(ipaddress.IPv6Address(packed))


FORBIDDEN_ADDRESSES = [
    # IPv4 : une adresse par plage interdite.
    "0.1.2.3",
    "10.1.2.3",
    "100.64.1.1",
    "127.0.0.1",
    "169.254.169.254",
    "172.16.0.1",
    "172.31.255.255",
    "192.0.0.8",
    "192.0.2.1",
    "192.88.99.1",
    "192.168.1.1",
    "198.18.0.1",
    "198.19.255.255",
    "198.51.100.1",
    "203.0.113.1",
    "224.0.0.1",
    "239.255.255.255",
    "240.0.0.1",
    "255.255.255.255",
    # IPv6 : une adresse par plage interdite.
    "::",
    "::1",
    "::7f00:1",  # IPv4-compatible (::127.0.0.1), obsolète
    "::808:808",  # IPv4-compatible avec une IPv4 publique : refusée aussi
    "::ffff:0:808:808",  # translated IPv4, obsolete: refused with a public one too
    "64:ff9b:1::1",
    "100::1",
    "2001:db8::1",
    "fc00::1",
    "fd00:ec2::254",
    "fe80::1",
    "fec0::1",
    "ff02::1",
    "2001:2::1",  # tests de performance (RFC 5180)
    "2001:10::1",  # ORCHID (RFC 4843)
    "3fff::1",  # documentation (RFC 9637)
    "5f00::1",  # SRv6 (RFC 9602)
    # IPv4 privée encapsulée.
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "::ffff:169.254.169.254",
    "64:ff9b::7f00:1",
    "64:ff9b::a00:1",
    "64:ff9b::c0a8:101",
    "2002:7f00:1::",
    "2002:a00:1::",
    # 6to4 et Teredo sont refusés en bloc, même avec des IPv4 publiques.
    "2002:808:808::",
    "2002:5db8:d822::",
    _teredo("10.0.0.1", "8.8.8.8"),  # serveur privé
    _teredo("8.8.8.8", "127.0.0.1"),  # client privé
    _teredo("8.8.8.8", "1.1.1.1"),  # serveur et client publics
    # Identifiant de zone.
    "fe80::1%eth0",
    "2606:4700:4700::1111%eth0",
]
PUBLIC_ADDRESSES = [
    "8.8.8.8",
    "1.1.1.1",
    "93.184.216.34",
    "2606:4700:4700::1111",
    "64:ff9b::808:808",  # NAT64 légitime vers une IPv4 publique
    "::ffff:8.8.8.8",
]


@pytest.mark.parametrize("address", FORBIDDEN_ADDRESSES)
def test_forbidden_ranges_and_encapsulated_private_addresses_are_refused(address: str) -> None:
    with pytest.raises(NonPublicAddressError):
        TargetPolicy().validate_addresses("example.com", [address])


@pytest.mark.parametrize("address", ["::ffff:0:808:808", "::ffff:0:a9fe:a9fe"])
def test_a_translated_ipv4_address_is_not_public(address: str) -> None:
    # Python can say that it is global: the list of the forbidden ranges decides.
    assert is_public_address(ipaddress.ip_address(address)) is False


@pytest.mark.parametrize("address", PUBLIC_ADDRESSES)
def test_public_addresses_stay_accepted(address: str) -> None:
    TargetPolicy().validate_addresses("example.com", [address])


@pytest.mark.parametrize("forbidden", ["10.0.0.5", "64:ff9b::a00:1", "224.0.0.1", "fec0::1"])
def test_one_forbidden_address_among_public_ones_refuses_everything(forbidden: str) -> None:
    with pytest.raises(NonPublicAddressError):
        TargetPolicy().validate_addresses("example.com", ["8.8.8.8", forbidden, "1.1.1.1"])


# Cibles d'un labo local : --allow-private les autorise.
LAB_ADDRESSES = [
    "127.0.0.1",
    "10.0.0.1",
    "192.168.1.1",
    "172.16.0.1",
    "100.64.1.1",
    "::1",
    "fc00::1",
    "fec0::1",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "64:ff9b::7f00:1",
    # Next to the metadata addresses: Tailscale, the local networks and the rest of 192.0.0.0/24.
    "100.100.100.199",
    "100.100.100.201",
    "fd00:ec2::253",
    "fd00:ec2::255",
    "192.0.0.191",
    "fd20:ce::253",
    "fd20:ce::255",
    "fd00:c1::a9fe:a9fd",
    "fd00:c1::a9fe:a9ff",
    "fd00:42::41",
    "fd00:42::43",
]

# Plages sans usage légitime pour un scan web (SSRF) : jamais débloquées par --allow-private.
ALWAYS_BLOCKED_ADDRESSES = [
    # Lien local (métadonnées cloud) : 169.254.0.0/16 et fe80::/10.
    "169.254.0.1",
    "169.254.169.254",
    "169.254.255.255",
    "fe80::1",
    "febf::1",
    # Non spécifié, « ce réseau » : 0.0.0.0/8 et ::.
    "0.0.0.0",
    "0.1.2.3",
    "0.255.255.255",
    "::",
    # Multicast : 224.0.0.0/4 et ff00::/8.
    "224.0.0.1",
    "239.255.255.255",
    "ff02::1",
    "ff00::1",
    # Réservé (classe E) : 240.0.0.0/4, dont la diffusion limitée 255.255.255.255.
    "240.0.0.0",
    "240.0.0.1",
    "255.255.255.254",
    "255.255.255.255",
    # Teredo : 2001::/32 en bloc, quelles que soient les IPv4 embarquées.
    "2001::",
    "2001:0:4136:e378:8000:63bf:3fff:fdd2",  # exemple de la RFC 4380
    "2001:0:ffff:ffff:ffff:ffff:ffff:ffff",  # dernière adresse de la plage
    _teredo("10.0.0.1", "8.8.8.8"),  # serveur privé
    _teredo("8.8.8.8", "127.0.0.1"),  # client privé
    _teredo("8.8.8.8", "1.1.1.1"),  # serveur et client publics
    # Les mêmes plages encapsulées en IPv6 : IPv4 mappée, NAT64, 6to4, IPv4-compatible.
    "::ffff:169.254.169.254",
    "::ffff:0.0.0.0",
    "::ffff:224.0.0.1",
    "::ffff:255.255.255.255",
    "64:ff9b::a9fe:a9fe",
    "64:ff9b::e000:1",
    "64:ff9b::f000:1",
    "2002:a9fe:a9fe::",
    "2002:f000:1::",
    "::a9fe:a9fe",
    "::f000:1",
    # IPv4 translated, and NAT64 for local use: whatever the IPv4 that they hold.
    "::ffff:0:a9fe:a9fe",
    "::ffff:0:7f00:1",
    "::ffff:0:808:808",
    "64:ff9b:1:a9fe:a9:fe00::",
    "64:ff9b:1::1",
    # The metadata of a cloud, outside the link-local range, also inside an IPv6 address.
    "fd00:ec2::254",
    "fd20:ce::254",
    "100.100.100.200",
    "192.0.0.192",
    "fd00:c1::a9fe:a9fe",
    "fd00:42::42",
    "::ffff:100.100.100.200",
    "64:ff9b::6464:64c8",
    "2002:6464:64c8::",
    "::c000:c0",
]


@pytest.mark.parametrize("address", LAB_ADDRESSES)
def test_allow_private_still_allows_lab_targets(address: str) -> None:
    TargetPolicy(allow_private=True).validate_addresses("localhost", [address])


@pytest.mark.parametrize("allow_private", [True, False])
@pytest.mark.parametrize("address", ALWAYS_BLOCKED_ADDRESSES)
def test_link_local_multicast_and_unspecified_are_always_refused(
    address: str, allow_private: bool
) -> None:
    with pytest.raises(NonPublicAddressError) as error:
        TargetPolicy(allow_private=allow_private).validate_addresses("exemple.test", [address])

    assert "--allow-private does not" in str(error.value)
    assert address in str(error.value)


def test_one_always_blocked_address_among_lab_ones_refuses_everything() -> None:
    with pytest.raises(NonPublicAddressError):
        TargetPolicy(allow_private=True).validate_addresses(
            "lab.test", ["127.0.0.1", "169.254.169.254"]
        )


def test_always_blocked_is_the_single_source_of_the_unconditional_blocks() -> None:
    from patchwork.safety.policy import ALWAYS_BLOCKED

    assert {str(network) for network in ALWAYS_BLOCKED} == {
        "169.254.0.0/16",
        "0.0.0.0/8",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "fe80::/10",
        "::/128",
        "ff00::/8",
        "2001::/32",
        "::ffff:0:0:0/96",
        "64:ff9b:1::/48",
        "fd00:ec2::254/128",
        "fd20:ce::254/128",
        "100.100.100.200/32",
        "192.0.0.192/32",
        "fd00:c1::a9fe:a9fe/128",
        "fd00:42::42/128",
    }


@pytest.mark.parametrize("allow_private", [True, False])
def test_the_teredo_block_does_not_swallow_the_rest_of_2001(allow_private: bool) -> None:
    """Seule 2001::/32 est bloquée : le reste de 2001::/16 (ex. Google DNS) reste accepté."""
    TargetPolicy(allow_private=allow_private).validate_addresses(
        "example.com", ["2001:4860:4860::8888"]
    )
