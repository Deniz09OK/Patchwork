"""Blocs ownership, probes et data_quality (introduits en v2, repris en v3), compatibilité v1."""

# ruff: noqa: E501  (table de mutations : une ligne par cas)

import copy
import hashlib
import json
import os
import random
import re
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from patchwork.exposure.interpret import interpret
from patchwork.report.build import build_report
from patchwork.report.export import (
    UnsupportedSchemaVersionError,
    json_schema,
    load_report,
    render_json,
    schema_path,
)
from patchwork.report.html import render_html
from patchwork.report.markdown import render_markdown
from patchwork.report.model import Report
from patchwork.report.model_v1 import Report as ReportV1
from patchwork.report.model_v4 import Report as ReportV4
from patchwork.safety.catalog import ProbeId, ProbeResponse
from patchwork.safety.ownership import ChallengeStore, Origin
from tests.unit import report_cases as cases

GOLDEN = Path(__file__).parent.parent / "fixtures" / "report"
UPDATE = os.environ.get("PATCHWORK_UPDATE_GOLDEN") == "1"
V1_SCHEMA_SHA256 = "541d5c649f7bd92444b7e5d2af82343051a86c4e017ac9643f178331a281ad8e"
ALL_CASES = {**cases.CASES, **cases.ACTIVE_CASES}


def build(name: str, **overrides) -> Report:
    arguments = {**ALL_CASES[name](), **overrides}
    return build_report(engine=cases.engine(), clock=cases.clock, tool_version="0.1.0", **arguments)


def data(name: str) -> dict[str, Any]:
    return json.loads(render_json(build(name)))


def text(path: Path) -> str:
    return path.read_bytes().decode("utf-8").replace("\r\n", "\n")


def validator(version: int = 5) -> Draft202012Validator:
    schema = json.loads(text(schema_path(version)))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


# --- Fichiers de référence ---


@pytest.mark.parametrize("name", list(cases.ACTIVE_CASES))
def test_active_json_matches_the_golden_file(name: str) -> None:
    rendered = render_json(build(name))
    golden = GOLDEN / f"{name}.json"
    if UPDATE:
        golden.write_bytes(rendered.encode("utf-8"))

    assert rendered == text(golden)


@pytest.mark.parametrize("name", list(ALL_CASES))
def test_every_report_validates_against_the_published_schema_and_the_model(name: str) -> None:
    rendered = json.loads(render_json(build(name)))

    validator().validate(rendered)
    assert Report.model_validate(rendered) == build(name)
    assert rendered["schema_version"] == 5


@pytest.mark.parametrize("name", list(cases.ACTIVE_CASES))
def test_active_goldens_validate_against_the_schema(name: str) -> None:
    validator().validate(json.loads(text(GOLDEN / f"{name}.json")))


# --- État passif explicite ---


@pytest.mark.parametrize("name", list(cases.CASES))
def test_passive_reports_say_explicitly_that_active_mode_was_not_requested(name: str) -> None:
    report = data(name)

    assert report["scan"]["mode"] == "passive"
    assert report["ownership"] == {
        "status": "not_requested",
        "method": None,
        "origin": None,
        "verified_at": None,
        "expires_at": None,
        "challenge_fingerprint": None,
    }
    assert report["probes"] == {"status": "not_requested", "max_requests": None, "results": []}
    assert report["data_quality"]["probes"] == {
        "requested": False,
        "complete": None,
        "budget_exhausted": None,
        "halted": None,
        "not_run": [],
        "errors": [],
        "inconclusive": [],
    }


def test_the_absence_of_probes_is_never_a_not_exposed_result() -> None:
    for name in cases.CASES:
        assert "not_exposed" not in render_json(build(name))


# --- Mode actif ---


def test_verified_ownership_block() -> None:
    ownership = data("active_verified")["ownership"]

    assert ownership == {
        "status": "verified",
        "method": "well-known",
        "origin": "https://lab.example",
        "verified_at": "2026-12-05T10:00:00Z",
        "expires_at": "2026-12-06T10:00:00Z",
        "challenge_fingerprint": cases.FINGERPRINT,
    }
    assert data("active_partial")["ownership"]["method"] == "meta"


def test_loopback_exemption_is_explicit_and_has_no_challenge_fingerprint() -> None:
    ownership = data("active_loopback")["ownership"]

    assert ownership["status"] == "loopback_exempt" and ownership["method"] == "loopback"
    assert ownership["challenge_fingerprint"] is None
    assert ownership["origin"] == "http://127.0.0.1:8080"


def test_active_verified_probes_are_sorted_and_carry_direct_remediations() -> None:
    probes = data("active_verified")["probes"]
    results = {item["id"]: item for item in probes["results"]}

    assert probes["status"] == "completed" and probes["max_requests"] == 12
    assert [item["id"] for item in probes["results"]] == [
        "git-head",
        "server-status",
        "directory-listing",
    ]
    git = results["git-head"]
    assert git["path"] == "/.git/HEAD" and git["status_code"] == 200
    assert (git["outcome"], git["confidence"], git["signature"]) == (
        "exposed",
        "confirmed",
        "git-head-ref",
    )
    assert git["reason"] == "signature_observed" and git["truncated"] is False
    assert git["remediation"]["match"] == "config"
    assert git["remediation"]["relation"] == "direct"
    assert git["remediation"]["entry_id"] == "EXP-GIT-HEAD" == git["editorial_severity"]["entry_id"]
    assert results["directory-listing"]["truncated"] is True
    clean = results["server-status"]
    assert clean["outcome"] == "not_exposed" and clean["remediation"] is None
    assert clean["editorial_severity"] is None and clean["signature"] is None


def test_editorial_severity_is_separate_from_cvss_and_has_no_numeric_priority() -> None:
    report = data("active_verified")
    exposed = [item for item in report["probes"]["results"] if item["outcome"] == "exposed"]

    for item in exposed:
        assert item["editorial_severity"] == {
            "level": "info",
            "basis": "knowledge-base",
            "entry_id": item["remediation"]["entry_id"],
        }
        assert not {"cvss", "priority", "severity", "epss", "kev"} & set(item)
    assert "cvss" not in json.dumps(report["probes"])
    assert "priority" not in json.dumps(report["probes"])
    assert [finding["id"] for finding in report["findings"]]  # les CVE gardent leur CVSS
    assert all("editorial_severity" not in finding for finding in report["findings"])


def test_an_exposure_without_a_validated_entry_has_an_explicit_absence_and_no_severity() -> None:
    from patchwork.remediation.engine import RemediationEngine

    report = build_report(
        engine=RemediationEngine([], clock=cases.clock),
        clock=cases.clock,
        tool_version="0.1.0",
        **cases.active_verified(),
    )
    git = json.loads(render_json(report))["probes"]["results"][0]

    assert git["outcome"] == "exposed"
    assert git["remediation"]["status"] == "none" and git["remediation"]["match"] == "none"
    assert git["remediation"]["relation"] == "none" and git["remediation"]["summary"]
    assert git["editorial_severity"] is None


def test_partial_probes_are_reported_in_data_quality_never_as_not_exposed() -> None:
    report = data("active_partial")
    results = {item["id"]: item for item in report["probes"]["results"]}

    assert report["probes"]["status"] == "partial"
    assert results["git-head"]["reason"] == "probe_failed"
    assert results["server-status"]["reason"] == "probes_halted"
    assert results["directory-listing"]["reason"] == "not_run"  # absente des résultats fournis
    assert all(
        item["outcome"] == "error" and item["status_code"] is None for item in results.values()
    )
    assert report["data_quality"]["probes"] == {
        "requested": True,
        "complete": False,
        "budget_exhausted": False,
        "halted": True,
        "not_run": ["server-status", "directory-listing"],
        "errors": ["git-head", "server-status", "directory-listing"],
        "inconclusive": [],
    }
    assert "not_exposed" not in json.dumps(report["probes"])


def test_degraded_active_report_distinguishes_every_state() -> None:
    report = data("active_degraded")
    results = {item["id"]: item for item in report["probes"]["results"]}
    quality = report["data_quality"]

    assert (results["git-head"]["outcome"], results["git-head"]["status_code"]) == (
        "inconclusive",
        302,
    )
    assert (results["server-status"]["outcome"], results["server-status"]["status_code"]) == (
        "error",
        500,
    )
    assert results["directory-listing"]["reason"] == "budget_exhausted"
    assert quality["probes"]["budget_exhausted"] is True
    assert quality["probes"]["inconclusive"] == ["git-head"]
    assert quality["probes"]["not_run"] == ["directory-listing"]
    assert quality["crawl_complete"] is False and quality["cve_complete"] is False
    assert all(item["confidence"] is None for item in results.values())


def test_data_quality_for_a_complete_active_report() -> None:
    quality = data("active_loopback")["data_quality"]

    assert quality["probes"]["complete"] is True and quality["probes"]["errors"] == []
    assert quality["crawl_complete"] is True and quality["cve_complete"] is None


# --- Absence de secrets et de contenu ---


def real_challenge(tmp_path: Path) -> tuple[str, str]:
    token = "Pr1v4t3-T0k3n-" + "Q" * 29
    store = ChallengeStore(tmp_path / "challenges.json", token_factory=lambda: token)
    issued = store.issue(Origin.parse("https://lab.example"))
    return issued.token, issued.challenge.token_sha256


def test_no_token_full_hash_or_published_content_in_any_artifact(tmp_path: Path) -> None:
    token, full_hash = real_challenge(tmp_path)
    state = (tmp_path / "challenges.json").read_text(encoding="utf-8")
    assert full_hash in state  # le hachage complet n'existe que dans l'état local
    for name in cases.ACTIVE_CASES:
        report = build(name)
        for artefact in (render_json(report), render_markdown(report), render_html(report)):
            assert (token in artefact) is False
            assert (full_hash in artefact) is False
            assert re.search(r"[0-9a-f]{64}", artefact) is None
            assert (full_hash[:12] in artefact) is (
                full_hash[:12] == cases.FINGERPRINT and "challenge_fingerprint" in artefact
            )


def test_probe_results_built_from_hostile_responses_leak_nothing() -> None:
    secret = "S3CR3T-BRANCH-AND-HOST"
    pages = {
        ProbeId.GIT_HEAD: f"ref: refs/heads/{secret}\n",
        ProbeId.SERVER_STATUS: (
            "<html><head><title>Apache Status</title></head><body>"
            f"<h1>Apache Server Status for {secret}.example (via 10.0.0.5)</h1></body></html>"
        ),
        ProbeId.DIRECTORY_LISTING: (
            "<html><head><title>Index of /</title></head><body><h1>Index of /</h1><pre>"
            f'<a href="../">../</a><a href="{secret}.sql">{secret}.sql</a></pre></body></html>'
        ),
    }
    results = [
        interpret(
            ProbeResponse(probe, 200, {"content-type": "text/html"}, body.encode(), truncated=False)
        )
        for probe, body in pages.items()
    ]
    report = build_report(
        engine=cases.engine(),
        clock=cases.clock,
        tool_version="0.1.0",
        **{**cases.minimal(), "ownership": cases.proof(), "probe_results": results},
    )

    assert [item.outcome.value for item in results] == ["exposed"] * 3
    for artefact in (render_json(report), render_markdown(report), render_html(report)):
        assert (secret in artefact) is False


# --- Cohérence : le modèle et le schéma refusent les mêmes mutations ---


def probe_of(report: dict, probe: str) -> dict:
    return next(item for item in report["probes"]["results"] if item["id"] == probe)


MUTATIONS = {
    "passive report with a verified ownership": ("minimal", lambda d: d["ownership"].update(
        status="verified", method="meta", origin="https://x.example",
        verified_at="2026-12-05T10:00:00Z", expires_at="2026-12-05T11:00:00Z",
        challenge_fingerprint="0123456789ab")),
    "active report without ownership": ("active_verified", lambda d: d["ownership"].update(
        status="not_requested", method=None, origin=None, verified_at=None, expires_at=None,
        challenge_fingerprint=None)),
    "passive mode with probes": ("active_verified", lambda d: d["scan"].update(mode="passive")),
    "active mode without probes": ("minimal", lambda d: d["scan"].update(mode="active-safe")),
    "verified without fingerprint": (
        "active_verified", lambda d: d["ownership"].update(challenge_fingerprint=None)),
    "verified with a long fingerprint": (
        "active_verified", lambda d: d["ownership"].update(challenge_fingerprint="a" * 64)),
    "verified with an uppercase fingerprint": (
        "active_verified", lambda d: d["ownership"].update(challenge_fingerprint="0123456789AB")),
    "verified by loopback method": (
        "active_verified", lambda d: d["ownership"].update(method="loopback")),
    "loopback with a fingerprint": (
        "active_loopback", lambda d: d["ownership"].update(challenge_fingerprint="0123456789ab")),
    "loopback with another method": (
        "active_loopback", lambda d: d["ownership"].update(method="meta")),
    "ownership without origin": ("active_verified", lambda d: d["ownership"].update(origin=None)),
    "origin with a path": (
        "active_verified", lambda d: d["ownership"].update(origin="https://lab.example/x")),
    "unknown ownership status": (
        "active_verified", lambda d: d["ownership"].update(status="trusted")),
    "extra ownership field": ("active_verified", lambda d: d["ownership"].update(token="x")),
    "not requested with a method": ("minimal", lambda d: d["ownership"].update(method="meta")),
    "expiry before verification": (
        "active_verified", lambda d: d["ownership"].update(expires_at="2026-12-04T10:00:00Z")),
    "path of another probe": (
        "active_verified", lambda d: probe_of(d, "git-head").update(path="/server-status")),
    "active mode with probes not requested": (
        "active_verified",
        lambda d: d["probes"].update(status="not_requested", max_requests=None, results=[])),
    "unknown probe": ("active_verified", lambda d: probe_of(d, "git-head").update(id="env-file")),
    "wrong path for a probe": (
        "active_verified", lambda d: probe_of(d, "git-head").update(path="/.env")),
    "exposed without signature": (
        "active_verified", lambda d: probe_of(d, "git-head").update(signature=None)),
    "exposed with another reason": (
        "active_verified", lambda d: probe_of(d, "git-head").update(reason="not_found")),
    "exposed without remediation": (
        "active_verified", lambda d: probe_of(d, "git-head").update(remediation=None)),
    "exposed with a probable confidence": (
        "active_verified", lambda d: probe_of(d, "git-head").update(confidence="probable")),
    "signature of another probe": (
        "active_verified", lambda d: probe_of(d, "git-head").update(signature="apache-server-status")),
    "not exposed with a signature": (
        "active_verified", lambda d: probe_of(d, "server-status").update(signature="apache-server-status")),
    "not exposed with a remediation": (
        "active_verified",
        lambda d: probe_of(d, "server-status").update(remediation=probe_of(d, "git-head")["remediation"])),
    "not exposed with an editorial severity": (
        "active_verified",
        lambda d: probe_of(d, "server-status").update(
            editorial_severity=probe_of(d, "git-head")["editorial_severity"])),
    "not exposed with a confirmed confidence": (
        "active_verified", lambda d: probe_of(d, "server-status").update(confidence="confirmed")),
    "not exposed without confidence": (
        "active_verified", lambda d: probe_of(d, "server-status").update(confidence=None)),
    "not exposed for an error reason": (
        "active_verified", lambda d: probe_of(d, "server-status").update(reason="server_error")),
    "inconclusive with a confidence": (
        "active_degraded", lambda d: probe_of(d, "git-head").update(confidence="possible")),
    "error with a confidence": (
        "active_degraded", lambda d: probe_of(d, "server-status").update(confidence="possible")),
    "no-response error with a status": (
        "active_partial", lambda d: probe_of(d, "git-head").update(status_code=200)),
    "response with a null status": (
        "active_degraded", lambda d: probe_of(d, "git-head").update(status_code=None)),
    "status out of range": (
        "active_degraded", lambda d: probe_of(d, "git-head").update(status_code=99)),
    "exposed with a null editorial severity": (
        "active_verified", lambda d: probe_of(d, "git-head").update(editorial_severity=None)),
    "severity citing another entry": (
        "active_verified",
        lambda d: probe_of(d, "git-head")["editorial_severity"].update(entry_id="EXP-DIR-LISTING")),
    "severity outside the editorial scale": (
        "active_verified",
        lambda d: probe_of(d, "git-head")["editorial_severity"].update(level="cvss")),
    "cvss on a probe": ("active_verified", lambda d: probe_of(d, "git-head").update(cvss=5.0)),
    "numeric priority on a probe": (
        "active_verified", lambda d: probe_of(d, "git-head").update(priority=100)),
    "missing probe": ("active_verified", lambda d: d["probes"]["results"].pop()),
    "extra probe": (
        "active_verified", lambda d: d["probes"]["results"].append(d["probes"]["results"][0])),
    "probes out of order": (
        "active_verified", lambda d: d["probes"]["results"].reverse()),
    "completed with an error": (
        "active_partial", lambda d: d["probes"].update(status="completed")),
    "partial with every probe concluded": (
        "active_verified", lambda d: d["probes"].update(status="partial")),
    "not requested with results": (
        "active_verified", lambda d: d["probes"].update(status="not_requested")),
    "wrong request budget": ("active_verified", lambda d: d["probes"].update(max_requests=13)),
    "passive with a budget": ("minimal", lambda d: d["probes"].update(max_requests=12)),
    "data quality out of sync": (
        "active_partial", lambda d: d["data_quality"]["probes"].update(complete=True)),
    "data quality missing": ("active_partial", lambda d: d.pop("data_quality")),
    "remediation with an unknown match": (
        "active_verified", lambda d: probe_of(d, "git-head")["remediation"].update(match="similar")),
    "unknown schema version": ("active_verified", lambda d: d.update(schema_version=6)),
    "previous schema version": ("active_verified", lambda d: d.update(schema_version=4)),
    "older schema version": ("active_verified", lambda d: d.update(schema_version=2)),
    "oldest schema version": ("active_verified", lambda d: d.update(schema_version=1)),
    "extra top-level field": ("active_verified", lambda d: d.update(debug=True)),
}  # fmt: skip

# Contraintes que JSON Schema ne peut pas exprimer : seul le modèle les refuse.
MODEL_ONLY = {
    "data quality out of sync",
    "completed with an error",
    "partial with every probe concluded",
    "origin with a path",
    "expiry before verification",
    "path of another probe",
    "severity citing another entry",
    "probes out of order",
    "wrong path for a probe",
    "signature of another probe",
}


@pytest.mark.parametrize("label", list(MUTATIONS))
def test_the_model_rejects_every_incoherent_report(label: str) -> None:
    name, mutate = MUTATIONS[label]
    broken = copy.deepcopy(data(name))
    mutate(broken)

    with pytest.raises(ValidationError):
        Report.model_validate(broken)
    if label == "previous schema version":
        # A report without AI numbered 4 is a valid version 4 report: the structure is the same.
        assert type(load_report(broken)) is ReportV4
        return
    with pytest.raises(
        UnsupportedSchemaVersionError if label == "unknown schema version" else ValidationError
    ):
        load_report(broken)


@pytest.mark.parametrize("label", [item for item in MUTATIONS if item not in MODEL_ONLY])
def test_the_published_schema_rejects_the_same_mutations(label: str) -> None:
    name, mutate = MUTATIONS[label]
    broken = copy.deepcopy(data(name))
    mutate(broken)

    assert not validator().is_valid(broken), label


# --- Déterminisme, tri stable, horloge ---


@pytest.mark.parametrize("name", list(cases.ACTIVE_CASES))
def test_output_is_identical_with_a_fixed_clock(name: str) -> None:
    assert render_json(build(name)) == render_json(build(name))


def test_probe_input_order_does_not_change_the_report() -> None:
    reference = render_json(build("active_verified"))
    generator = random.Random(11)
    for _ in range(10):
        arguments = cases.active_verified()
        generator.shuffle(arguments["probe_results"])
        report = build_report(
            engine=cases.engine(), clock=cases.clock, tool_version="0.1.0", **arguments
        )
        assert render_json(report) == reference


def test_dates_come_from_the_proof_and_generated_at_from_the_injected_clock() -> None:
    report = data("active_verified")

    assert report["generated_at"] == "2026-12-05T10:00:00Z"
    assert report["ownership"]["verified_at"] == "2026-12-05T10:00:00Z"
    assert report["ownership"]["expires_at"] == "2026-12-06T10:00:00Z"


def test_the_builder_refuses_half_active_inputs_and_duplicate_probes() -> None:
    base = cases.minimal()
    engine = cases.engine()

    with pytest.raises(ValueError, match="requires both"):
        build_report(engine=engine, ownership=cases.proof(), **base)
    with pytest.raises(ValueError, match="requires both"):
        build_report(engine=engine, probe_results=[], **base)
    with pytest.raises(ValueError, match="Duplicate result"):
        build_report(
            engine=engine,
            ownership=cases.proof(),
            probe_results=[cases.CLEAN_GIT, cases.CLEAN_GIT],
            **base,
        )


# --- Choix du schéma selon schema_version ---


@pytest.mark.parametrize("name", ["minimal", "full", "degraded"])
def test_existing_v1_reports_still_validate_against_their_original_schema(name: str) -> None:
    v1 = json.loads(text(GOLDEN / "v1" / f"{name}.json"))

    validator(1).validate(v1)
    assert v1["schema_version"] == 1 and "ownership" not in v1 and "probes" not in v1
    assert isinstance(load_report(v1), ReportV1)
    assert not validator(2).is_valid(v1)  # un rapport v1 n'est pas valide en v2
    assert not validator(1).is_valid(data(name))  # et inversement


def test_the_v1_schema_file_is_unchanged_and_in_sync_with_the_frozen_model() -> None:
    raw = text(schema_path(1))

    assert hashlib.sha256(raw.encode("utf-8")).hexdigest() == V1_SCHEMA_SHA256
    assert json.loads(raw) == json_schema(1)
    assert json.loads(raw)["properties"]["schema_version"]["const"] == 1


def test_published_v2_schema_is_in_sync_with_the_model() -> None:
    assert json.loads(text(schema_path(2))) == json_schema(2)
    assert text(schema_path(2)) == text(schema_path(2)).rstrip("\n") + "\n"
    assert schema_path(2).name == "report-v2.schema.json"


def test_a_reader_picks_the_model_from_schema_version() -> None:
    v1 = json.loads(text(GOLDEN / "v1" / "minimal.json"))
    v2 = data("active_verified")

    assert isinstance(load_report(v1), ReportV1)
    assert isinstance(load_report(v2), Report)


@pytest.mark.parametrize(
    "document",
    [
        {},
        {"schema_version": 0},
        {"schema_version": 6},
        {"schema_version": 99},
        {"schema_version": "2"},
        {"schema_version": 2.0},
        {"schema_version": True},
        {"schema_version": None},
        {"schema_version": [2]},
        [],
        None,
        "2",
    ],
)
def test_a_reader_refuses_an_unknown_or_malformed_version(document: Any) -> None:
    with pytest.raises(UnsupportedSchemaVersionError, match="Unsupported report version"):
        load_report(document)
