"""remediate_config : association par identifiant exact, jamais par similarité."""

from datetime import date
from urllib.parse import urlsplit

import pytest

from patchwork.models import Component, Confidence, RemediationMatch
from patchwork.remediation.engine import (
    CONFIG_CAVEAT,
    PROBE_ENTRY_IDS,
    KnowledgeBaseError,
    RemediationEngine,
)
from patchwork.remediation.loader import default_knowledge_root
from patchwork.remediation.schema import ConfigEntry, KnowledgeDocument
from patchwork.remediation.validate import validate_knowledge_base
from patchwork.safety.catalog import ProbeId
from tests.unit.kb_helpers import config_entry, cve_entry

TODAY = date(2026, 12, 5)
# The day on which the sources of the directory listing entry were read again.
LISTING_REVIEWED = date(2026, 12, 27)
# The real base holds reviews up to this day: an earlier clock would refuse them as future dates.
LOADED_ON = date(2026, 12, 28)
ROOT = default_knowledge_root()
EXPECTED = {
    ProbeId.GIT_HEAD: "EXP-GIT-HEAD",
    ProbeId.SERVER_STATUS: "EXP-SERVER-STATUS",
    ProbeId.DIRECTORY_LISTING: "EXP-DIR-LISTING",
}


def real(today: date = LOADED_ON) -> RemediationEngine:
    return RemediationEngine.from_knowledge_base(clock=lambda: today)


def engine_with(*entries: dict) -> RemediationEngine:
    return RemediationEngine(
        [KnowledgeDocument.model_validate(entry).root for entry in entries], clock=lambda: TODAY
    )


def real_entries() -> dict[str, ConfigEntry]:
    result = validate_knowledge_base(ROOT, today=LOADED_ON)
    assert result.errors == ()
    return {
        item.entry.id: item.entry for item in result.entries if isinstance(item.entry, ConfigEntry)
    }


# --- Les trois entrées réelles ---


def test_the_schema_accepts_the_exp_identifiers_and_the_base_validates() -> None:
    entries = real_entries()

    assert sorted(entries) == ["EXP-DIR-LISTING", "EXP-GIT-HEAD", "EXP-SERVER-STATUS"]
    for name in entries:
        assert (ROOT / "config" / f"{name.lower()}.yaml").is_file()


def test_every_probe_has_exactly_one_entry_and_the_mapping_is_the_expected_one() -> None:
    assert dict(PROBE_ENTRY_IDS) == EXPECTED
    assert set(PROBE_ENTRY_IDS) == set(ProbeId)
    assert set(PROBE_ENTRY_IDS.values()) == set(real_entries())
    with pytest.raises(TypeError):
        PROBE_ENTRY_IDS[ProbeId.GIT_HEAD] = "autre"  # type: ignore[index]


@pytest.mark.parametrize("probe", list(ProbeId))
def test_each_probe_gets_its_own_reviewed_remediation(probe) -> None:
    result = real().remediate_config(probe)
    entry = real_entries()[EXPECTED[probe]]

    assert result.match is RemediationMatch.CONFIG and result.available
    assert result.entry_id == EXPECTED[probe] == entry.id
    assert result.title == entry.title and result.summary == entry.summary
    assert result.steps == tuple(entry.steps)
    assert [(item.platform, item.code) for item in result.snippets] == [
        (item.platform, item.code) for item in entry.snippets
    ]
    assert result.references == tuple(entry.references)
    assert result.reviewed_on == entry.last_reviewed
    assert result.fixed_in == () and result.confidence is Confidence.CONFIRMED
    assert CONFIG_CAVEAT in result.caveats and result.source == "kb" and not result.indirect


def test_each_entry_gets_the_expected_distinct_content() -> None:
    results = {probe: real().remediate_config(probe) for probe in ProbeId}

    assert len({result.entry_id for result in results.values()}) == 3
    git, status, listing = (results[p] for p in ProbeId)
    assert {item.platform for item in git.snippets} == {"nginx", "apache", "iis"}
    assert {item.platform for item in status.snippets} == {"apache"}
    assert {item.platform for item in listing.snippets} == {"nginx", "apache", "iis"}


def test_the_confidence_of_the_probe_result_is_kept_and_never_raised() -> None:
    possible = real().remediate_config(ProbeId.GIT_HEAD, Confidence.POSSIBLE)
    probable = real().remediate_config(ProbeId.GIT_HEAD, Confidence.PROBABLE)

    assert possible.confidence is Confidence.POSSIBLE
    assert any("verified manually" in caveat for caveat in possible.caveats)
    assert probable.confidence is Confidence.PROBABLE


def test_an_old_review_date_adds_the_stale_caveat() -> None:
    old = real(date(2028, 1, 1)).remediate_config(ProbeId.SERVER_STATUS)

    assert any("not reviewed for" in caveat for caveat in old.caveats)


# --- Absence, identifiant inconnu, aucune similarité ---


@pytest.mark.parametrize("probe", list(ProbeId))
def test_without_a_validated_entry_the_result_is_no_remediation_yet(probe) -> None:
    empty = engine_with()

    result = empty.remediate_config(probe)

    assert result.match is RemediationMatch.NONE and not result.available
    assert result.summary.startswith("No validated remediation yet")
    assert str(probe.value) in result.summary
    assert result.steps == () and result.snippets == () and result.references == ()
    assert result.entry_id is None and result.title is None and result.reviewed_on is None


@pytest.mark.parametrize(
    "unknown",
    ["git-head", "EXP-GIT-HEAD", "/.git/HEAD", "inconnu", "", None, 3, ("git-head",)],
)
def test_an_identifier_that_is_not_a_probe_id_gets_nothing(unknown) -> None:
    result = real().remediate_config(unknown)  # type: ignore[arg-type]

    assert result.match is RemediationMatch.NONE
    assert result.summary.startswith("No validated remediation yet")
    assert result.entry_id is None


def test_a_missing_entry_is_never_replaced_by_a_similar_one() -> None:
    # Seule EXP-SERVER-STATUS existe : les autres sondes n'en héritent pas.
    engine = engine_with(
        config_entry(id="EXP-SERVER-STATUS", title="Statut"),
        config_entry(id="EXP-GIT-HEADER", title="Voisin par le nom"),
        config_entry(id="EXP-GIT", title="Préfixe"),
        cve_entry(id="CVE-2026-0001"),
    )

    assert engine.remediate_config(ProbeId.SERVER_STATUS).entry_id == "EXP-SERVER-STATUS"
    for probe in (ProbeId.GIT_HEAD, ProbeId.DIRECTORY_LISTING):
        assert engine.remediate_config(probe).match is RemediationMatch.NONE


def test_other_config_entries_are_never_used_for_a_probe() -> None:
    engine = engine_with(config_entry(id="HDR-TEST-MISSING"))

    assert all(engine.remediate_config(probe).match is RemediationMatch.NONE for probe in ProbeId)


def test_a_duplicate_config_entry_is_a_base_error() -> None:
    with pytest.raises(KnowledgeBaseError, match="Duplicate"):
        engine_with(config_entry(id="EXP-GIT-HEAD"), config_entry(id="EXP-GIT-HEAD"))


def test_cve_and_component_lookups_ignore_config_entries() -> None:

    engine = real()
    result = engine.remediate_component(Component("nginx", "1.18.0", (), Confidence.PROBABLE))

    assert result.match is not RemediationMatch.CONFIG


# --- Contenu : sources, extraits, avertissements ---

OFFICIAL = {
    "EXP-GIT-HEAD": {
        "git-scm.com",
        "nginx.org",
        "httpd.apache.org",
        "learn.microsoft.com",
    },
    "EXP-SERVER-STATUS": {"httpd.apache.org"},
    "EXP-DIR-LISTING": {
        "nginx.org",
        "httpd.apache.org",
        "learn.microsoft.com",
        "docs.python.org",
    },
}


@pytest.mark.parametrize("name", sorted(OFFICIAL))
def test_entries_cite_official_documentation_and_a_real_review_date(name) -> None:
    entry = real_entries()[name]

    assert {urlsplit(url).hostname for url in entry.references} == OFFICIAL[name]
    assert all(url.startswith("https://") for url in entry.references)
    assert entry.last_reviewed == (LISTING_REVIEWED if name == "EXP-DIR-LISTING" else TODAY)
    assert entry.severity.value == "info" and "not a CVSS score" in entry.summary
    assert "does not prove" in entry.summary  # une exposition n'est pas une exploitation


@pytest.mark.parametrize("name", sorted(OFFICIAL))
def test_steps_separate_fixing_from_verifying_and_warn_about_testing(name) -> None:
    steps = real_entries()[name].steps

    assert any(step.startswith("Fix:") for step in steps)
    assert any(step.startswith("Verification:") for step in steps)
    assert all(step.startswith(("Fix:", "Verification:")) for step in steps)
    assert any(
        "without cutting off" in step
        or "does not block" in step
        or "not to cut off" in step
        or "cut off the tools" in step
        or "nothing depends" in step
        for step in steps
    )


@pytest.mark.parametrize("name", sorted(OFFICIAL))
def test_entries_state_which_servers_are_not_covered(name) -> None:
    summary = real_entries()[name].summary

    assert "no remediation is validated" in summary


def test_the_configuration_snippets_are_the_documented_directives_only() -> None:
    entries = real_entries()
    code = {
        (name, item.platform): item.code
        for name, entry in entries.items()
        for item in entry.snippets
    }

    assert "deny all;" in code["EXP-GIT-HEAD", "nginx"]
    assert "location ~ /\\.git(/|$)" in code["EXP-GIT-HEAD", "nginx"]
    assert "<DirectoryMatch" in code["EXP-GIT-HEAD", "apache"]
    assert "Require all denied" in code["EXP-GIT-HEAD", "apache"]
    assert '<add segment=".git" />' in code["EXP-GIT-HEAD", "iis"]
    assert "hiddenSegments" in code["EXP-GIT-HEAD", "iis"]
    assert "SetHandler server-status" in code["EXP-SERVER-STATUS", "apache"]
    assert "Require local" in code["EXP-SERVER-STATUS", "apache"]
    assert "autoindex off;" in code["EXP-DIR-LISTING", "nginx"]
    assert "Options -Indexes" in code["EXP-DIR-LISTING", "apache"]
    assert '<directoryBrowse enabled="false" />' in code["EXP-DIR-LISTING", "iis"]
    assert {key for key in code} == {
        ("EXP-GIT-HEAD", "nginx"),
        ("EXP-GIT-HEAD", "apache"),
        ("EXP-GIT-HEAD", "iis"),
        ("EXP-SERVER-STATUS", "apache"),
        ("EXP-DIR-LISTING", "nginx"),
        ("EXP-DIR-LISTING", "apache"),
        ("EXP-DIR-LISTING", "iis"),
    }


def test_the_nginx_snippet_of_the_listing_goes_into_the_existing_block() -> None:
    # nginx refuses a configuration with two "location /" blocks, and a directive given twice.
    snippets = {item.platform: item.code for item in real_entries()["EXP-DIR-LISTING"].snippets}
    lines = snippets["nginx"].splitlines()

    assert [line for line in lines if not line.startswith("#")] == ["autoindex off;"]
    assert 'In the existing "location /" block: replace "autoindex on;"' in lines[0]


def test_no_snippet_claims_to_be_universal() -> None:
    for entry in real_entries().values():
        for item in entry.snippets:
            assert "universal" not in item.code.lower()
        assert "to be adapted" in " ".join(entry.steps)
