"""What an explanation never says: a reassuring sentence, or to go back to an older version."""

import pytest

from patchwork.ai.claims import goes_back, reassures
from patchwork.ai.types import AdaptationRequest, OutputRejectedError, Rejection
from patchwork.ai.validate import technical_tokens, validate_output
from tests.unit.ai_helpers import raw

REASSURING = [
    "The current version 1.18.0 is not vulnerable.",
    "Your version is not affected.",
    "Otherwise, no upgrade is needed.",
    "No theme, plugin, or library updates are required.",
    "There is no need to restart.",
    "If the resolver directive is not used, you do not need to upgrade.",
    "Updating the plugins is not necessary.",
    "Only PHP versions 8.3.8, 8.2.20, or 8.1.29 or later are safe.",
    "The server is now secure.",
    "The fix is already installed.",
    "This CVE can be ignored.",
    "The update is optional.",
    "This is not a security risk.",
    "There is nothing to do.",
    # the same claims in other words
    "This isn\u2019t vulnerable.",
    "You don't have to upgrade.",
    "You needn't restart the server.",
    "You cannot be affected, so do not worry.",
    "The site is unaffected.",
    "It is no longer vulnerable.",
    "This is no longer a risk.",
    "Your version is not one of the affected versions.",
    "The current version has no known security flaws.",
    "No further action is required.",
    "There are no updates required.",
    "The server does not need an update.",
    "The site doesn't need to be updated.",
    "An upgrade is unnecessary.",
    "You can keep the current version.",
    "The upgrade can safely be postponed.",
    "This flaw is unlikely to be exploited.",
    "The installed version (1.18.0) is patched.",
    "The installed version already has the fix.",
    "The installed version includes the fix.",
    "Your server is up to date.",
    "The flaw has been fixed.",
    "It is not only safe but fast.",
    "The nginx server is well protected.",
]
GOING_BACK = [
    "Update to 1.31.11 or later, or downgrade to 1.30.9 or earlier.",
    "Update to 1.31.11 or later, or to 1.30.9 or earlier.",
    "Roll back to 1.18.0.",
    "You should go back to the previous version.",
    "Revert to version 3.3.",
    "Install an older version.",
    "Install version 1.30.9 or earlier.",
    "You can also use an earlier release.",
    "Switch to the previous branch.",
    "Update to 1.30.9 or lower.",
]
ORDINARY = [
    "The installed version of jQuery (3.4.1) is not fixed for two XSS flaws, which are fixed in "
    "version 3.5.0 or later.",
    "Drupal 8.4.x is no longer supported, an upgrade is required.",
    "The version number does not prove the state of the fixes.",
    "It may be necessary to adapt your own code.",
    "This branch no longer receives fixes, so an upgrade is required.",
    "There is no fix for this branch, so upgrading to 8.3.8 is required.",
    "No fix exists for this branch: an upgrade to 8.5.1 is required.",
    "There is no fix for this flaw in the 8.4 branch, install 8.5.1.",
    "Do not stop at 2.4.50, which is affected too. Install 2.4.51 or later.",
    "Versions 8.0 and earlier are end-of-life. Install 8.3.8 or later.",
    "This version is not safe. Update to 3.5.0.",
    "This version is not very secure. Install 3.5.0 or later.",
    "An attacker does not need to log in. Install version 2.4.51.",
    "The flaw is already exploited by attackers. Install version 7.58.",
    "It has already been fixed in 3.5.0. Update to this version or later.",
    "The installed version does not include the fix. Install 4.20.0 or later.",
    "The installed version is not up to date. Update to 3.5.0 or later.",
    "The upgrade must not be ignored.",
    "Version 1.18.0 is older than the fixed version. Install 1.30.4 or later.",
    "Sites that use an older version of jQuery are vulnerable. Install 3.5.0 or later.",
    "Update from an earlier version to 1.31.11 or later.",
    "When the resolver directive is used, nginx 1.18.0 can write outside its memory. Install "
    "version 1.20.1 or later.",
]


def request_with(text: str) -> AdaptationRequest:
    """Data that contain the text itself: only the two new checks can refuse it."""
    return AdaptationRequest.create(
        component="nginx",
        version="1.18.0",
        entry_id="CVE-2021-23017",
        title="nginx",
        summary=text,
        steps=(text,),
    )


def rejection(text: str) -> Rejection:
    with pytest.raises(OutputRejectedError) as error:
        validate_output(raw({"summary": text}), request_with(text))
    return error.value.reason


@pytest.mark.parametrize("text", REASSURING)
def test_a_reassuring_sentence_is_refused_even_if_the_data_have_it(text: str) -> None:
    assert reassures(text)
    assert rejection(text) is Rejection.REASSURANCE


@pytest.mark.parametrize("text", GOING_BACK)
def test_the_advice_to_install_an_older_version_is_refused_even_if_the_data_have_it(
    text: str,
) -> None:
    assert goes_back(text)
    assert rejection(text) is Rejection.OLDER_VERSION


@pytest.mark.parametrize("text", ORDINARY)
def test_a_sentence_that_describes_the_flaw_or_the_upgrade_is_accepted(text: str) -> None:
    assert not reassures(text) and not goes_back(text)
    assert validate_output(raw({"summary": text}), request_with(text)).summary == text


@pytest.mark.parametrize("text", [*REASSURING[:14], *GOING_BACK])
def test_the_claim_is_found_after_an_ordinary_sentence_and_in_capitals(text: str) -> None:
    for longer in (f"The installed version has a flaw. {text}", text.upper()):
        assert reassures(longer) or goes_back(longer), longer


def test_the_older_checks_come_first() -> None:
    text = "The server is now secure with version 9.9.9."

    assert technical_tokens(text) == {"num:9.9.9"}
    with pytest.raises(OutputRejectedError) as error:
        validate_output(raw({"summary": text}), request_with("nginx"))
    assert error.value.reason is Rejection.NEW_TECHNICAL_TOKEN


def test_the_messages_are_fixed() -> None:
    assert str(OutputRejectedError(Rejection.REASSURANCE)) == (
        "AI output rejected: reassuring statement."
    )
    assert str(OutputRejectedError(Rejection.OLDER_VERSION)) == (
        "AI output rejected: advice to install an older version."
    )
