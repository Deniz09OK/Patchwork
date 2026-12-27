"""Versions that come from the package of a Linux distribution.

A distribution often fixes a CVE without changing the version number, while the NVD only knows this
number. Such a CVE is still shown, with a warning.
"""

import re

from patchwork.models import Component

#: A closed list: the name to show, and how the headers write it. The text of the target is never
#: shown.
_DISTRIBUTIONS = tuple(
    (name, re.compile(expression, re.IGNORECASE))
    for name, expression in (
        ("Ubuntu", r"ubuntu"),
        ("Debian", r"debian|[+~]deb"),
        ("Red Hat", r"red[ -]?hat"),
        ("CentOS", r"centos"),
        ("Rocky Linux", r"\brocky\b"),
        ("AlmaLinux", r"almalinux"),
        ("Oracle Linux", r"oracle linux|\(oracle\)"),
        ("Amazon Linux", r"amazon linux|\(amazon\)"),
        ("SUSE", r"suse"),
    )
)
_ADVICE = (
    "distribution, which often fixes a CVE without changing the version number: some of its CVEs "
    "can already be fixed. Compare the installed package with the security notices of the "
    "distribution."
)


def distribution_of(component: Component) -> str | None:
    """The distribution that a header names in the version of this component, if any.

    Only the proof of the component counts: "Apache/2.4.38 (Debian)" says nothing of the PHP that
    runs with it, which is often compiled apart.
    """
    headers = [item.detail for item in component.evidence if item.source.startswith("header:")]
    for name, expression in _DISTRIBUTIONS:
        if any(expression.search(header) for header in headers):
            return name
    return None


def package_caveat(component: Component) -> str | None:
    """The warning for a component that comes from the package of a distribution."""
    distribution = distribution_of(component)
    if distribution is None:
        return None
    label = f"{component.name} {component.version}" if component.version else component.name
    return f"{label} comes from a package of the {distribution} {_ADVICE}"


def is_package_caveat(text: str) -> bool:
    return text.endswith(_ADVICE)
