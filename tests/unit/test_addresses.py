"""The limits of the addresses that the target writes: a longer one is refused."""

import unicodedata

import pytest

from patchwork.addresses import check_address, check_host

LONGEST_HOST = "\u00e9" * 253

ACCEPTED = {
    "length": "/" + "a" * 7999,
    "international name": f"https://{LONGEST_HOST}/a",
    "path": "https://lab.test/" + "\u00e9" * 300,
    "path with two slashes": "/a//" + "\u00e9" * 300,
    "parameters": "https://lab.test?" + "\u00e9" * 300,
    "token in ASCII": f"https://user:{'k' * 300}@lab.test/a",
    "path that is not a scheme": "\u00e9a://" + "\u00e9" * 300,
}
REFUSED = {
    "length": "/" + "a" * 8000,
    "international name": f"https://{LONGEST_HOST}\u00e9/a",
    "without a scheme": f"//{LONGEST_HOST}\u00e9",
    "before the parameters": f"//{LONGEST_HOST}\u00e9?a",
    "before the fragment": f"//{LONGEST_HOST}\u00e9#a",
    "password": f"https://user:{LONGEST_HOST}@lab.test/a",
    "spaces that are not read": f" ht\ttps:/\n/{LONGEST_HOST}\u00e9/a",
}


@pytest.mark.parametrize("address", ACCEPTED.values(), ids=ACCEPTED)
def test_an_address_within_the_limits_is_accepted(address: str) -> None:
    check_address(address)


@pytest.mark.parametrize("address", REFUSED.values(), ids=REFUSED)
def test_an_address_beyond_the_limits_is_refused(monkeypatch, address: str) -> None:
    with monkeypatch.context() as patch, pytest.raises(ValueError, match="is too long"):
        patch.delattr(unicodedata, "normalize")  # nothing converts the name of the host
        check_address(address)


def test_an_address_of_any_length_can_have_a_valid_host() -> None:
    check_host("https://\u00e9cole.test/" + "a" * 100_000)
