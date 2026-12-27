"""The versions that come from the package of a Linux distribution."""

import pytest

from patchwork.distributions import distribution_of, is_package_caveat, package_caveat
from patchwork.models import Component, Confidence, Evidence


def found(detail: str, source: str = "header:server", version: str | None = "2.4.38") -> Component:
    evidence = (Evidence("https://lab.example/", source, detail),)
    return Component("apache", version, evidence, Confidence.PROBABLE)


HEADERS = {
    "Apache/2.4.38 (Debian)": "Debian",
    "PHP/7.3.31-1~deb10u1": "Debian",
    "PHP/8.2.7-1+deb12u1": "Debian",
    "nginx/1.18.0 (Ubuntu)": "Ubuntu",
    "PHP/7.4.3-4ubuntu2.24": "Ubuntu",
    "PHP/8.1.2-1+ubuntu22.04.1+deb.sury.org+1": "Ubuntu",
    "Apache/1.3.27 (Unix)  (Red-Hat/Linux)": "Red Hat",
    "Apache/2.2.15 (Red Hat)": "Red Hat",
    "Apache/2.4.37 (Red Hat Enterprise Linux)": "Red Hat",
    "Apache/2.4.6 (CentOS)": "CentOS",
    "Apache/2.4.37 (centos)": "CentOS",
    "Apache/2.4.37 (rocky)": "Rocky Linux",
    "Apache/2.4.53 (Rocky Linux)": "Rocky Linux",
    "Apache/2.4.37 (AlmaLinux)": "AlmaLinux",
    "Apache/2.2.15 (Oracle)": "Oracle Linux",
    "Apache/2.4.37 (Oracle Linux Server)": "Oracle Linux",
    "Apache/2.4.54 (Amazon)": "Amazon Linux",
    "Apache/2.4.62 (Amazon Linux)": "Amazon Linux",
    "Apache/2.2.12 (Linux/SUSE)": "SUSE",
    "Apache/2.4.51 (SUSE)": "SUSE",
}


@pytest.mark.parametrize(("header", "name"), HEADERS.items(), ids=HEADERS)
@pytest.mark.parametrize("change", [str, str.upper, str.lower])
def test_the_header_of_a_package_names_its_distribution(header: str, name: str, change) -> None:
    assert distribution_of(found(change(header))) == name


@pytest.mark.parametrize(
    "header",
    [
        "Apache/2.4.38 (Unix)",
        "Apache/2.4.38 (Win64)",
        "Apache/2.4.38 (Fedora)",  # not in the list: it follows the versions of the projects
        "PHP/7.4.3",
        "PHP/7.4.3-dev",
        "nginx/1.18.0 (rockyroad)",
        "nginx/1.18.0 (Oracle Cloud)",
        "nginx/1.18.0 (Amazon CloudFront)",
    ],
)
def test_another_header_names_no_distribution(header: str) -> None:
    assert distribution_of(found(header)) is None and package_caveat(found(header)) is None


@pytest.mark.parametrize("source", ["html:meta-generator", "html:script-src", "cookie:name"])
def test_only_a_header_counts(source: str) -> None:
    assert distribution_of(found("a page about Debian (Debian)", source)) is None


def test_the_warning_names_the_component_and_never_quotes_the_header() -> None:
    caveat = package_caveat(found("Apache/2.4.38 (Debian zq7Marker)"))

    assert caveat == (
        "apache 2.4.38 comes from a package of the Debian distribution, which often fixes a CVE "
        "without changing the version number: some of its CVEs can already be fixed. Compare the "
        "installed package with the security notices of the distribution."
    )
    assert is_package_caveat(caveat) and not is_package_caveat("Another caveat.")
    unknown = package_caveat(found("nginx (Debian)", version=None))
    assert unknown is not None and unknown.startswith("apache comes from a package of the Debian")
