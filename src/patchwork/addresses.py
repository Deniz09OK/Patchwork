"""The limits of the addresses that the target writes.

An address that exceeds them leads nowhere: it is ignored, like one that cannot be read.
"""

import re
from urllib.parse import urlsplit

#: RFC 9110 (section 4.1) recommends to support at least this length, and the servers refuse longer
#: addresses: about 8 KB for Apache and nginx.
MAX_ADDRESS_LENGTH = 8000

#: The longest name of the DNS.
MAX_HOST_LENGTH = 253

_NOT_ASCII = re.compile(r"[^\x00-\x7f]")


def check_address(address: str) -> None:
    """Raises ``ValueError``, as ``urlsplit`` does, if the address or its host is too long."""
    if len(address) > MAX_ADDRESS_LENGTH:
        raise ValueError("The address is too long.")
    check_host(address)


def check_host(address: str) -> None:
    """Raises ``ValueError`` if an address has an international host name that is too long."""
    if address.isascii():
        return
    # Only the length counts: "_" takes the place of each letter that is not in ASCII.
    if len(urlsplit(_NOT_ASCII.sub("_", address)).netloc) > MAX_HOST_LENGTH:
        raise ValueError("The name of the host is too long.")
