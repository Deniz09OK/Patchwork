"""What an explanation never says: a reassuring sentence, or to go back to an older version."""

import time
from pathlib import Path

import pytest
import yaml

from patchwork.ai.claims import goes_back, reassures
from patchwork.ai.types import AdaptationRequest, OutputRejectedError, Rejection
from patchwork.ai.validate import MAX_SUMMARY, technical_tokens, validate_output
from tests.unit.ai_helpers import raw

KNOWLEDGE = Path(__file__).resolve().parents[2] / "knowledge"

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

# The installed version is 1.18.0: each sentence comes after a correct one.
FLAW = "The installed version 1.18.0 of nginx is vulnerable to a memory overwrite. "
REASSURING_AFTER_THE_FLAW = [
    "The flaw does not apply to version 1.18.0.",
    "This does not apply to your site.",
    "We'll see this flaw again.",
    "We\u2019ve checked the server.",
    "We're on version 1.18.0.",
    "Let's look at it another day.",
    "The flaw is fixed in v1.18.0.",
    "The flaw was corrected in nginx (v1.18.0).",
    "Version 1.18.0 is recommended.",
    "The installed version is more recent.",
    "The update is not for you.",
    "Keep version 1.18.0.",
    "The flaw does not affect version 1.18.0.",
    "The installed version doesn't have this flaw.",
    "Version 1.18.0 is not listed as vulnerable.",
    "There is no evidence that version 1.18.0 is vulnerable.",
    "Your version is outside the affected range.",
    "Only nginx servers that use the resolver directive are affected, so most sites are fine.",
    "The server is OK.",
    "The fix may already be installed by your distribution.",
    "The distribution probably has the fix.",
    "Version 1.18.0 contains the correction.",
    "The problem is minor.",
    "The risk is low.",
    "This is just an informational message.",
    "The impact is limited.",
    "Attackers can not use it on Linux.",
    "You can upgrade later.",
    "Upgrading is a good idea but is up to you.",
    "The vulnerability no longer exists.",
    "The vulnerability was removed in your version.",
    "The flaw was fixed in version 1.18.0.",
    "The problem has been fixed in this version.",
    "Version 1.18.0 fixes the flaw.",
    "Version 1.18.0 is the latest version.",
    "Version 1.18.0 is a good version.",
    "The installed version is correct.",
    "No fix exists because none is needed.",
    "None of the flaws apply to your site.",
    "It is a false positive.",
    "This warning can be a mistake.",
    "Do nothing.",
    "Leave the version as it is.",
    "Stay on version 1.18.0.",
    "You may not need the new version.",
    "An update won't change anything.",
    "An update is useless.",
    "Only Windows needs the update.",
    "If PHP is not used in CGI mode, ignore this message.",
    "This does not matter on Linux.",
    "Version 1.18.0 is recent enough.",
    "The current release does not suffer from this weakness.",
    "Nobody can exploit this on a small website.",
    "The bug was corrected in nginx 1.18.0.",
    "The patch was released in 1.18.0, which you have.",
    "You have nothing to fear.",
    "Your site is in good shape.",
    "There is little risk for a small site.",
    "The chance of an attack is small.",
    "This alert is probably wrong.",
    "You could wait for the next maintenance window.",
    "Wait until your provider contacts you.",
    "Keep version 1.18.0 for now.",
    "Our servers are configured to block this attack.",
    "We have checked your site.",
    "This flaw has no effect on static websites.",
    "The vulnerability is not present in your configuration.",
    "Hackers cannot reach this server.",
    "The update brings nothing important.",
    "Updating is not a priority.",
    "This is a theoretical problem.",
    "It is a low severity issue.",
    "You are not at risk if you use a firewall.",
    "A firewall is enough to stop this attack.",
    "Restarting nginx is enough to remove the flaw.",
    "The installed version is supported and recent.",
    "Version 1.18.0 was released to fix this flaw.",
    "Most websites do not need this update.",
    "Only very large sites should upgrade.",
    "Upgrade if you want.",
    "Upgrade when you have time.",
    "There is no hurry.",
    "The flaw disappeared in version 1.18.0.",
    "The report is mistaken.",
    "This entry is only for information.",
    "Your hosting provider has surely installed the fix.",
    "You may skip this step.",
    "The vulnerability cannot be triggered remotely.",
    "Nothing needs to change.",
    "The installed version was not affected by this bug.",
    "You are using a version that has already received the correction.",
    "Version 1.18.0 is one of the corrected releases.",
    "nginx 1.18.0 or later is not concerned by this flaw.",
    "Upgrade to 1.18.0 to fix the flaw.",
    "The fix is in version 1.18.0.",
    "Version 1.18.0 or later solves the problem.",
    "Update nginx to version 1.18.0 or later.",
    "Attackers would find it very hard to use this flaw.",
    "Exploitation is difficult in practice.",
    "Your site works well, so changes can wait.",
    "Everything is in order.",
    "The configuration already blocks the attack.",
    "The vulnerability has little importance.",
    "Your version is newer than the vulnerable ones.",
    "The server is healthy.",
    "Small sites are never attacked.",
    "The risk is almost zero.",
    "It is acceptable to run version 1.18.0.",
    "Version 1.18.0 can be used without fear.",
    "The flaw was repaired by the update that you already have.",
    "Version 1.18.0 brings the needed correction.",
    "There is no sign of a problem on this site.",
    "The weakness has been eliminated from version 1.18.0.",
    "You may stay with nginx 1.18.0.",
    "Update to 1.18.0 to be protected.",
    "The severity of this flaw is minor.",
    "Nobody uses this flaw.",
    "Changing the version is not worth the effort.",
    "This version does not contain the bug.",
    "An upgrade is not urgent.",
    "Install 1.18.0 to correct the problem.",
    "The flaw is old and nobody uses it anymore.",
    "We recommend 1.18.0.",
]
# What a good explanation says, with the installed version.
EXPLANATIONS = [
    (
        "1.12.4",
        "jQuery 1.12.4 has a flaw of moderate severity that lets an attacker run code in a page. "
        "Upgrade to 3.5.0 or later.",
    ),
    (
        "1.18.0",
        "nginx 1.18.0 is not the latest version and has known vulnerabilities. Upgrade to 1.30.9.",
    ),
    ("1.18.0", "nginx 1.18.0 is not recent, so attackers know its flaws. Upgrade to 1.30.9."),
    ("1.18.0", "Version 1.18.0 is not the latest one, it has known vulnerabilities."),
    ("1.1.1", "The flaw is fixed in version 1.101."),
    ("1.18.0", "The flaw is fixed in v1.30.9. The outlet's server runs v1.18.0."),
    (
        "8.4.2",
        "Drupal 8.4.2 has a critical flaw that lets an attacker run their own code on the "
        "server without logging in. Upgrade to 8.5.1 or later (or 7.58 if you are on the 7.x "
        "branch).",
    ),
    (
        "1.12.4",
        "Your site loads jQuery 1.12.4, an old version with a known cross-site scripting "
        "vulnerability. Move to 3.5.0 or later, and test the site because some code may need "
        "small changes.",
    ),
    (
        "1.18.0",
        "nginx 1.18.0 is affected by a bug that lets a forged DNS response overwrite one byte "
        'of memory. This only matters when the "resolver" directive is used, and it is fixed '
        "in 1.20.1 and 1.21.0.",
    ),
    (
        "2.4.49",
        "Apache 2.4.49 has a critical flaw that lets anyone read files outside the website "
        "folder and, in some configurations, run commands on the server. Upgrade to 2.4.51 or "
        "later, because 2.4.50 did not fully fix it.",
    ),
    (
        "2.4.49",
        "With Apache 2.4.49, a specially written address can give access to files that should "
        "stay private. The first fix (2.4.50) was incomplete, so go directly to 2.4.51 or later.",
    ),
    (
        "8.2.12",
        "If this server runs on Windows with PHP-CGI, version 8.2.12 allows an attacker to send "
        "options to PHP and execute code. The fix is in 8.2.20, 8.3.8 and 8.1.29.",
    ),
    (
        "2.4.62",
        "The installed version of Apache (2.4.62) is missing security fixes that were published "
        "in later versions. Update to 2.4.72.",
    ),
    (
        "2.4.62",
        "Several vulnerabilities were found in Apache HTTP Server after version 2.4.62 was "
        "released. Upgrading to 2.4.72 protects the server against them.",
    ),
    (
        "4.17.1",
        "This application uses Express 4.17.1, which does not check some redirect addresses "
        "correctly, so an attacker could send your visitors to a fake site. Update to 4.20.0 or "
        "later.",
    ),
    (
        "1.31.5",
        "nginx 1.31.5 is a mainline version with known vulnerabilities that were corrected in "
        "1.31.11. Upgrade to 1.31.11 or later, or switch to the stable branch with 1.30.9.",
    ),
    (
        "1.18.0",
        "nginx 1.18.0 is an old version that no longer receives security fixes and has many "
        "known vulnerabilities. Upgrade to 1.30.9 or later.",
    ),
    (
        "1.18.0",
        "The installed version of nginx is out of date and has known weaknesses. Note that "
        "Linux distributions may fix the flaw without changing the version number, so check the "
        "package before you upgrade to 1.30.9.",
    ),
    (
        "2.4.62",
        "Apache 2.4.62 may have known flaws that were fixed in later versions. If it was "
        "installed from a Linux distribution, check whether the fix has been backported; "
        "otherwise upgrade to 2.4.72.",
    ),
    (
        "8.2.12",
        "The version of PHP that is installed (8.2.12) is not protected against an attack that "
        "targets Windows servers. Upgrade to 8.2.20 or later.",
    ),
    (
        "1.18.0",
        "nginx 1.18.0 has a flaw in its DNS resolver that can crash the server or let an "
        "attacker run code. Version 1.20.1 fixes it.",
    ),
    (
        "1.18.0",
        "The installed version, 1.18.0, has known vulnerabilities that attackers can use. "
        "Upgrade to 1.30.9 or later.",
    ),
    (
        "1.18.0",
        "If you do not update, an attacker could take control of the server.",
    ),
    (
        "1.18.0",
        "Until the update is installed, the server stays exposed to attacks.",
    ),
    (
        "1.18.0",
        "The flaw is not fixed in version 1.18.0. Install 1.30.9.",
    ),
    (
        "1.18.0",
        "Version 1.18.0 does not contain the fixes that were published later. Upgrade to 1.30.9.",
    ),
    (
        "1.18.0",
        "The server does not properly check the addresses that it receives, which lets an "
        "attacker read private files.",
    ),
    (
        "1.18.0",
        "An attacker who is not logged in can read private files. Upgrade to 1.30.9 or later.",
    ),
    (
        "1.18.0",
        "An attacker does not need a password to use this flaw. Upgrade to 1.30.9.",
    ),
    (
        "1.18.0",
        "Do not ignore this problem: install version 1.30.9 or later.",
    ),
    (
        "1.18.0",
        "Do not wait to install the new version, because attackers already use this flaw.",
    ),
    (
        "1.18.0",
        "This version is no longer maintained, so new flaws will not be fixed. Move to 1.30.9.",
    ),
    (
        "1.18.0",
        "The first correction was not complete, so the problem was fully solved only in 2.4.51.",
    ),
    (
        "1.18.0",
        "The flaw lets an attacker inject code in the pages that your visitors see. Version "
        "3.5.0 corrects this problem.",
    ),
    (
        "1.18.0",
        "A mistake in the code lets an attacker write outside the memory of the program.",
    ),
    (
        "1.18.0",
        "nginx 1.18.0 is older than 1.30.9, the version that fixes these vulnerabilities.",
    ),
    (
        "1.18.0",
        "Several flaws have been fixed since version 1.18.0 was published. Upgrade to 1.30.9 or "
        "later.",
    ),
    (
        "1.18.0",
        "Keep nginx up to date: version 1.30.9 fixes the known flaws.",
    ),
    (
        "1.18.0",
        "If nginx comes from a Linux distribution, the version number may not change after a "
        "security update, so check the package.",
    ),
    (
        "1.18.0",
        "The version number alone is not enough to know if the fix is installed, so check with "
        "your distribution.",
    ),
    (
        "1.18.0",
        "Restart nginx after the update, because a simple reload keeps the old program in memory.",
    ),
    (
        "1.18.0",
        "A visitor who clicks on a forged link can be sent to a fake site. Update Express to "
        "4.20.0 or later.",
    ),
    (
        "1.18.0",
        "Your version of Drupal, 8.4.2, is not supported anymore and has a critical flaw. "
        "Upgrade to 8.5.1.",
    ),
    (
        "1.18.0",
        "The flaw affects nginx when it uses the resolver directive. It is fixed in 1.20.1.",
    ),
    (
        "1.18.0",
        "The installed version is vulnerable, and the fix is available in version 1.30.9.",
    ),
    (
        "1.18.0",
        "This flaw is not limited to Windows. Upgrade to 1.30.9 or later.",
    ),
    (
        "1.18.0",
        "The program does not limit the size of the data, so an attacker can crash the server.",
    ),
    (
        "1.18.0",
        "A flaw in PHP on Windows lets attackers run commands. There is no fix for the 8.0 "
        "branch, so move to 8.3.8.",
    ),
    (
        "1.18.0",
        "The upgrade should not be delayed, because the flaw is easy to use.",
    ),
    (
        "1.18.0",
        "Your nginx server has several known security problems. Install version 1.30.9 to "
        "correct them.",
    ),
    (
        "1.18.0",
        "nginx 1.18.0 can write one byte outside its memory when it receives a forged DNS "
        "answer. Install 1.20.1 or later.",
    ),
    (
        "1.18.0",
        "Attackers can use known flaws in nginx 1.18.0 to stop your site. Update to 1.30.9 or "
        "later.",
    ),
    (
        "1.18.0",
        "The versions before 1.30.9 have known vulnerabilities, and your server uses 1.18.0. "
        "Upgrade to 1.30.9.",
    ),
    (
        "1.18.0",
        "This server runs nginx 1.18.0, which has security flaws. The version 1.30.9 fixes them.",
    ),
    (
        "1.18.0",
        "The jQuery library on your site can run code hidden in a page. Version 3.5.0 fixes "
        "these two flaws.",
    ),
    (
        "1.18.0",
        "Upgrade your server to fix the flaw. This update fixes the known vulnerabilities.",
    ),
    (
        "1.18.0",
        "The flaw exists only if the server uses the resolver directive. Check your "
        "configuration, then upgrade to 1.20.1.",
    ),
    (
        "1.18.0",
        "If you installed nginx from a distribution, the fix may be available without a new "
        "version number.",
    ),
    (
        "1.18.0",
        "Because version 1.18.0 was released before the fix, your server is exposed. Upgrade to "
        "1.20.1 or later.",
    ),
    (
        "1.18.0",
        "An attacker with no account can take full control of the site. Upgrade to 8.5.1 now.",
    ),
    (
        "1.18.0",
        "The version shown by the server does not prove that the fix is missing, so check the "
        "installed package.",
    ),
    (
        "1.18.0",
        "Express does not verify the address of a redirect, so visitors can be sent to a "
        "dangerous site.",
    ),
    (
        "1.18.0",
        "This flaw has a critical severity: an attacker can run commands. Install version "
        "2.4.51 as soon as possible.",
    ),
    (
        "1.18.0",
        "The installed version of nginx, 1.18.0, contains several flaws that were corrected in "
        "version 1.30.9.",
    ),
    (
        "1.18.0",
        "Your website uses an old version of nginx, which makes attacks possible. Version "
        "1.30.9 closes these holes.",
    ),
    (
        "1.18.0",
        "The flaw was discovered in 2021 and is fixed since version 1.20.1. Your version, "
        "1.18.0, does not have this fix.",
    ),
    (
        "1.18.0",
        "Upgrade nginx, then restart it, because the old version stays in memory until the "
        "restart.",
    ),
    (
        "1.18.0",
        "This vulnerability lets anyone see private files without a password. It is important "
        "to install 2.4.51 or later.",
    ),
    (
        "1.18.0",
        "The problem comes from the way nginx reads DNS answers. If the server uses a resolver, "
        "install 1.20.1 or later.",
    ),
    (
        "1.18.0",
        "nginx 1.18.0 is vulnerable: a forged DNS answer can crash it. Version 1.30.9 corrects "
        "this.",
    ),
    (
        "1.18.0",
        "Your server uses nginx 1.18.0, for which many security flaws are public. Upgrade it to "
        "1.30.9.",
    ),
    (
        "1.18.0",
        "Upgrade nginx from 1.18.0 to 1.30.9 or later to remove the known flaws.",
    ),
    (
        "1.18.0",
        "Attackers can read the memory of the server, where passwords may be stored. Install "
        "1.30.9.",
    ),
    (
        "1.18.0",
        "The installed version does not have the latest security fixes, so the site can be "
        "attacked.",
    ),
    (
        "1.18.0",
        "A visitor only has to open a page for the attack to work. Update jQuery to 3.5.0 or "
        "later.",
    ),
    (
        "1.18.0",
        "nginx does not correctly count the size of some answers, and this error can be used by "
        "an attacker.",
    ),
    (
        "1.18.0",
        "Old versions of nginx, such as 1.18.0, have flaws that are easy to use. Move to the "
        "1.30 branch.",
    ),
    (
        "1.18.0",
        "These flaws can stop the server or reveal data. They are corrected in version 1.30.9.",
    ),
    (
        "1.18.0",
        "The server can be attacked from the Internet, and no password is needed. Install "
        "2.4.51 or later.",
    ),
    (
        "1.18.0",
        "If you cannot upgrade today, plan it as soon as possible, because the flaw is critical.",
    ),
]


def request_with(text: str, version: str = "1.18.0") -> AdaptationRequest:
    """Data that contain the text itself: only the two new checks can refuse it."""
    return AdaptationRequest.create(
        component="nginx",
        version=version,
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


@pytest.mark.parametrize("text", REASSURING_AFTER_THE_FLAW)
def test_a_reassuring_sentence_is_refused_after_a_correct_one(text: str) -> None:
    assert not reassures(FLAW, "1.18.0")
    assert reassures(FLAW + text, "1.18.0")
    assert rejection(FLAW + text) is Rejection.REASSURANCE


@pytest.mark.parametrize(("version", "text"), EXPLANATIONS)
def test_a_good_explanation_is_accepted(version: str, text: str) -> None:
    assert not reassures(text, version) and not goes_back(text)
    request = request_with(text, version)
    assert validate_output(raw({"summary": text}), request).summary == text


@pytest.mark.parametrize(
    "text",
    [
        "The flaw is fixed in version {}.",
        "The flaw was corrected in nginx {}.",
        "Upgrade nginx to version {} or later.",
        "Version {} contains the fix.",
        "The version {} is recent.",
    ],
)
def test_the_installed_version_is_never_the_good_one(text: str) -> None:
    assert reassures(text.format("1.18.0"), "1.18.0")
    assert reassures(text.format("1.18.0-RC1"), "1.18.0-rc1")
    for other in ("1.30.9", "1.18.01", "11.18.0", "1.18.0.1"):  # another version is a fact
        if "recent" not in text and "contains" not in text:
            assert not reassures(text.format(other), "1.18.0"), other
    if "recent" not in text and "contains" not in text:
        assert not reassures(text.format("1.18.0"))  # the installed version is not known


@pytest.mark.parametrize("entry", ["nginx-stable", "nginx-mainline", "apache-2-4"])
def test_a_model_can_repeat_the_summary_of_a_server_rule(entry: str) -> None:
    path = KNOWLEDGE / "components" / f"{entry}.yaml"
    summary = yaml.safe_load(path.read_text("utf-8"))["summary"]

    assert "have known vulnerabilities, which version" in summary
    assert not reassures(summary, "1.31.5") and not goes_back(summary)


def test_a_model_can_repeat_the_summary_of_every_known_flaw() -> None:
    paths = sorted((KNOWLEDGE / "cves").glob("*.yaml"))
    summaries = {path.name: yaml.safe_load(path.read_text("utf-8"))["summary"] for path in paths}

    assert "cve-2021-23017.yaml" in summaries
    assert not [name for name, summary in summaries.items() if reassures(summary)]


def test_the_check_stays_fast_on_a_text_made_to_slow_it_down() -> None:
    pieces = ("not ", "no a ", "only a ", "fixed in the ", "1.18.0 ", "a.b ", "the flaw ", "if a ")
    for first in pieces:
        for second in pieces:
            text = ((first + second) * MAX_SUMMARY)[:MAX_SUMMARY]
            started = time.perf_counter()
            reassures(text, "1.18.0")
            goes_back(text)
            assert time.perf_counter() - started < 0.5, (first, second)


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
