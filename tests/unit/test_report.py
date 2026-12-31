import copy
import importlib.resources
import json
import os
import random
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from patchwork.cve.service import CVEAssessment
from patchwork.models import Component, Confidence, Evidence, Severity
from patchwork.recon.crawler import CrawlResult
from patchwork.remediation.engine import RemediationEngine
from patchwork.report.build import build_report
from patchwork.report.export import (
    json_schema,
    render_json,
    render_schema,
    schema_path,
    write_json,
)
from patchwork.report.model import Report
from patchwork.report.sanitize import MASK, sanitize_text, sanitize_url
from tests.unit import report_cases as cases

GOLDEN = Path(__file__).parent.parent / "fixtures" / "report"
UPDATE = os.environ.get("PATCHWORK_UPDATE_GOLDEN") == "1"


def build(name: str, **overrides) -> Report:
    arguments = {**cases.CASES[name](), **overrides}
    return build_report(engine=cases.engine(), clock=cases.clock, tool_version="0.1.0", **arguments)


def text(path: Path) -> str:
    return path.read_bytes().decode("utf-8").replace("\r\n", "\n")


def published_schema() -> dict:
    return json.loads(text(schema_path()))


def validator() -> Draft202012Validator:
    schema = published_schema()
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


# --- Fichiers de référence et schéma publié -------------------------------------------------


@pytest.mark.parametrize("name", list(cases.CASES))
def test_json_matches_the_golden_file(name: str) -> None:
    rendered = render_json(build(name))
    golden = GOLDEN / f"{name}.json"
    if UPDATE:
        golden.write_bytes(rendered.encode("utf-8"))

    assert rendered == text(golden)


@pytest.mark.parametrize("name", list(cases.CASES))
def test_rendered_json_and_goldens_validate_against_the_published_schema(name: str) -> None:
    schema_validator = validator()

    schema_validator.validate(json.loads(render_json(build(name))))
    schema_validator.validate(json.loads(text(GOLDEN / f"{name}.json")))


def test_published_schema_is_in_sync_with_the_model() -> None:
    assert json.loads(text(schema_path())) == json_schema()
    assert text(schema_path()) == render_schema()


def test_published_schema_is_versioned_and_packaged() -> None:
    schema = published_schema()

    assert schema_path().name == "report-v5.schema.json"
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["schema_version"] == {
        "const": 5,
        "title": "Schema Version",
        "type": "integer",
    }
    assert "schema_version" in schema["required"]
    assert schema["additionalProperties"] is False
    for name in (
        "report-v1.schema.json",
        "report-v2.schema.json",
        "report-v3.schema.json",
        "report-v4.schema.json",
        "report-v5.schema.json",
    ):
        resource = importlib.resources.files("patchwork.report") / "schemas" / name
        assert resource.is_file()


def test_the_schema_rejects_invalid_reports() -> None:
    schema_validator = validator()
    good = json.loads(render_json(build("full")))
    mutations = {
        "unknown schema version": lambda d: d.update(schema_version=6),
        "previous schema version": lambda d: d.update(schema_version=4),
        "older schema version": lambda d: d.update(schema_version=2),
        "oldest schema version": lambda d: d.update(schema_version=1),
        "missing schema version": lambda d: d.pop("schema_version"),
        "extra field": lambda d: d.update(extra=1),
        "bad timestamp": lambda d: d.update(generated_at="2026-12-05 10:00:00"),
        "timestamp without Z": lambda d: d.update(generated_at="2026-12-05T10:00:00+01:00"),
        "bad confidence": lambda d: d["findings"][0].update(confidence="certain"),
        "kev as string": lambda d: d["findings"][0].update(kev="oui"),
        "bad relation": lambda d: d["findings"][0]["remediation"].update(relation="proche"),
        "bad date": lambda d: d["findings"][0]["remediation"].update(reviewed_on="05/12/2026"),
        "bad source status": lambda d: d["cve_correlation"]["sources"]["nvd"].update(status="ok"),
        "missing remediation": lambda d: d["findings"][0].pop("remediation"),
        "cvss rating from the editorial scale": lambda d: d["findings"][0]["cvss"].update(
            rating="info"
        ),
    }

    for label, mutate in mutations.items():
        broken = copy.deepcopy(good)
        mutate(broken)
        assert not schema_validator.is_valid(broken), label


def test_schema_version_policy_is_enforced_by_the_model() -> None:
    data = json.loads(render_json(build("minimal")))

    assert Report.model_validate(data).schema_version == 5
    for other in (1, 2, 3, 4, 6):
        with pytest.raises(ValidationError):
            Report.model_validate({**data, "schema_version": other})
    assert Report.model_validate_json(render_json(build("full"))) == build("full")


# --- Sortie déterministe -------------------------------------------------------------------


@pytest.mark.parametrize("name", list(cases.CASES))
def test_output_is_identical_with_a_fixed_clock(name: str) -> None:
    assert render_json(build(name)) == render_json(build(name))


def test_output_does_not_depend_on_input_order() -> None:
    reference = render_json(build("full"))
    generator = random.Random(7)
    for _ in range(10):
        arguments = cases.full()
        components = list(arguments["components"])
        generator.shuffle(components)
        assessment = arguments["assessment"]
        findings = list(assessment.findings)
        generator.shuffle(findings)
        shuffled = CVEAssessment(
            findings=tuple(findings),
            assessed=assessment.assessed,
            stale_sources=assessment.stale_sources,
        )
        report = build("full", components=components, assessment=shuffled)

        assert render_json(report) == reference


def test_findings_are_sorted_by_priority_then_identifier_and_those_to_verify_are_last() -> None:
    report = build("full")

    assert [(finding.id, finding.priority.value) for finding in report.findings] == [
        ("CVE-2026-0001", 11_098),
        ("CVE-2026-0002", 575),
        ("CVE-2099-0001", 0),
        ("CVE-2026-0003", 40),  # "possible"
    ]
    assert [component.name for component in report.components] == [
        "hugo",
        "jquery",
        "nginx",
        "php",
        "wordpress",
    ]


def test_json_format_is_stable_and_portable(tmp_path: Path) -> None:
    rendered = render_json(build("full"))

    assert rendered.endswith("}\n") and not rendered.endswith("\n\n")
    assert "\r" not in rendered
    assert "é" in rendered and "\\u00e9" not in rendered  # UTF-8, pas d'échappement ASCII
    assert rendered.startswith('{\n  "ai"')

    def check_sorted(pairs: list) -> dict:
        keys = [key for key, _ in pairs]
        assert keys == sorted(keys)
        return dict(pairs)

    json.loads(rendered, object_pairs_hook=check_sorted)

    target = tmp_path / "report.json"
    write_json(build("full"), target)
    raw = target.read_bytes()
    assert raw == rendered.encode("utf-8")
    assert b"\r" not in raw and not raw.startswith(b"\xef\xbb\xbf")


def test_timestamps_and_dates_use_one_explicit_utc_format() -> None:
    from datetime import datetime, timedelta, timezone

    paris = timezone(timedelta(hours=1))
    moment = datetime(2026, 12, 5, 11, 0, 0, 999_999, tzinfo=paris)
    built = build_report(
        engine=cases.engine(), clock=lambda: moment, tool_version="0.1.0", **cases.full()
    )
    data = json.loads(render_json(built))

    assert data["generated_at"] == "2026-12-05T10:00:00Z"
    assert data["cve_correlation"]["sources"]["nvd"]["stale_since"] == "2026-12-02T12:00:00Z"
    reviewed = {
        finding["remediation"]["reviewed_on"]
        for finding in data["findings"]
        if finding["remediation"]["reviewed_on"]
    }
    assert reviewed == {"2026-12-01"}


# --- États dégradés et valeurs nulles --------------------------------------------------------


def test_unknown_values_are_null_never_false_or_zero() -> None:
    data = json.loads(render_json(build("degraded")))
    finding = data["findings"][0]

    assert finding["kev"] is None
    assert finding["epss"] is None
    assert finding["priority"] == {
        "complete": False,
        "missing_inputs": ["epss", "kev"],
        "value": 98,
    }


def test_known_false_and_missing_scores_are_kept_distinct() -> None:
    data = json.loads(render_json(build("full")))
    by_id = {finding["id"]: finding for finding in data["findings"]}

    assert by_id["CVE-2026-0002"]["kev"] is False
    assert by_id["CVE-2099-0001"]["kev"] is False
    assert by_id["CVE-2099-0001"]["epss"] is None  # source disponible, pas de score publié
    assert by_id["CVE-2099-0001"]["priority"]["complete"] is True
    assert by_id["CVE-2026-0001"]["kev"] is True


def test_a_single_unavailable_source_marks_the_priority_incomplete() -> None:
    findings = cases.full()["assessment"].findings[:1]
    only_kev_down = CVEAssessment(findings=findings, assessed=(cases.NGINX,), kev_available=False)
    only_epss_down = CVEAssessment(findings=findings, assessed=(cases.NGINX,), epss_available=False)

    kev = build("full", assessment=only_kev_down).findings[0].priority
    epss = build("full", assessment=only_epss_down).findings[0].priority

    assert (kev.complete, kev.missing_inputs) == (False, ["kev"])
    assert (epss.complete, epss.missing_inputs) == (False, ["epss"])


def test_degraded_scan_exposes_sources_unassessed_components_and_crawl_state() -> None:
    data = json.loads(render_json(build("degraded")))
    correlation = data["cve_correlation"]

    assert correlation["requested"] is True and correlation["complete"] is False
    assert correlation["unassessed_components"] == [{"name": "wordpress", "version": "5.8"}]
    assert correlation["sources"] == {
        "epss": {"stale_since": None, "status": "unavailable"},
        "kev": {"stale_since": None, "status": "unavailable"},
        "nvd": {"stale_since": None, "status": "fresh"},
    }
    assert data["scan"]["crawl_interrupted"] is True
    assert data["scan"]["pages_explored"] == 1
    assert data["scan"]["pages_not_explored"][0]["fatal"] is True
    checks = {component["name"]: component["cve_check"] for component in data["components"]}
    assert checks == {"nginx": "assessed", "wordpress": "unassessed"}


def test_the_list_of_components_that_were_not_assessed_is_whole() -> None:
    """Each one has its reason, and only the NVD can make the correlation incomplete."""
    branch = cases.component("apache", "2.4")
    components = [cases.NGINX, cases.CUSTOM, cases.PHP, branch, cases.WORDPRESS]
    answered = CVEAssessment(findings=(), assessed=(cases.NGINX, cases.WORDPRESS))
    missing = CVEAssessment(findings=(), assessed=(cases.NGINX,), unassessed=(cases.WORDPRESS,))
    never = [("apache", "2.4"), ("hugo", "0.120.0"), ("php", None)]

    for assessment, complete, expected in (
        (answered, True, never),
        (missing, False, [*never, ("wordpress", "5.8")]),
    ):
        report = build("full", components=components, assessment=assessment)
        listed = [
            (item.name, item.version) for item in report.cve_correlation.unassessed_components
        ]
        assert (listed, report.cve_correlation.complete) == (expected, complete)
        checks = {item.name: item.cve_check for item in report.components}
        assert [checks[name] for name, _ in never] == ["not_applicable"] * 3
        assert checks["wordpress"] == ("assessed" if complete else "unassessed")
        validator().validate(json.loads(render_json(report)))


def test_stale_data_is_flagged_with_its_date_and_never_presented_as_fresh() -> None:
    sources = json.loads(render_json(build("full")))["cve_correlation"]["sources"]

    assert sources["nvd"] == {"stale_since": "2026-12-02T12:00:00Z", "status": "stale"}
    assert sources["kev"]["status"] == "fresh" and sources["kev"]["stale_since"] is None


def test_source_states_when_nothing_was_queried_or_everything_failed() -> None:
    nothing = CVEAssessment(findings=())
    all_down = CVEAssessment(findings=(), unassessed=(cases.NGINX,))

    quiet = build("full", assessment=nothing).cve_correlation.sources
    down = build("full", assessment=all_down).cve_correlation.sources
    skipped = build("minimal").cve_correlation

    assert (quiet.nvd.status, quiet.epss.status, quiet.kev.status) == (
        "not_queried",
        "not_queried",
        "fresh",
    )
    assert down.nvd.status == "unavailable"
    assert (skipped.requested, skipped.complete) == (False, None)
    assert {skipped.sources.nvd.status, skipped.sources.kev.status} == {"not_queried"}


def test_report_without_cve_correlation_has_no_findings() -> None:
    data = json.loads(render_json(build("minimal")))

    assert data["findings"] == []
    assert data["components"][0]["cve_check"] == "not_requested"
    assert data["cve_correlation"]["unassessed_components"] == []


def test_scan_information_tool_and_limits() -> None:
    data = json.loads(render_json(build("full")))

    assert data["tool"] == {"name": "patchwork", "version": "0.1.0"}
    assert data["scan"]["mode"] == "passive"
    assert data["scan"]["limits"]["max_pages"] == 10
    assert data["scan"]["limits"]["max_depth"] == 1
    assert data["scan"]["allow_private"] is True
    assert data["schema_version"] == 5


# --- Sévérité et CVSS ------------------------------------------------------------------------


def test_cvss_is_a_score_with_its_rating_and_never_an_editorial_severity() -> None:
    data = json.loads(render_json(build("full")))
    by_id = {finding["id"]: finding for finding in data["findings"]}

    assert by_id["CVE-2026-0001"]["cvss"] == {"base_score": 9.8, "rating": "critical"}
    assert by_id["CVE-2099-0001"]["cvss"] is None  # pas de score : aucune sévérité affichée
    assert '"severity"' not in render_json(
        build("full")
    )  # la sévérité éditoriale de la base n'est pas exposée


def test_a_zero_score_has_the_cvss_none_rating() -> None:
    assessment = CVEAssessment(
        findings=(
            cases.finding(
                "CVE-2026-0001",
                cases.NGINX,
                priority=0,
                cvss=0.0,
                severity=Severity.INFO,
                kev=False,
                epss=None,
            ),
        ),
        assessed=(cases.NGINX,),
    )

    finding = build("full", assessment=assessment).findings[0]

    assert finding.cvss is not None and finding.cvss.rating == "none"


# --- Remédiations ----------------------------------------------------------------------------


def test_direct_indirect_and_missing_remediations() -> None:
    data = json.loads(render_json(build("full")))
    by_id = {finding["id"]: finding["remediation"] for finding in data["findings"]}

    entry = by_id["CVE-2026-0001"]
    assert (entry["match"], entry["relation"], entry["status"]) == ("cve", "direct", "available")
    assert entry["fixed_in"] == ["1.20.1"] and entry["manual_verification_required"] is False

    citing_rule = by_id["CVE-2026-0002"]
    assert (citing_rule["match"], citing_rule["relation"]) == ("component", "direct")

    indirect = by_id["CVE-2099-0001"]
    assert (indirect["match"], indirect["relation"]) == ("component", "indirect")
    assert indirect["manual_verification_required"] is True
    assert any("does not cite CVE-2099-0001" in caveat for caveat in indirect["caveats"])
    assert indirect["entry_id"] == "jquery-lt-3-5-0"

    missing = by_id["CVE-2026-0003"]
    assert (missing["match"], missing["relation"], missing["status"]) == ("none", "none", "none")
    assert missing["summary"].startswith("No validated remediation yet")
    assert missing["entry_id"] is None and missing["reviewed_on"] is None
    assert missing["manual_verification_required"] is True  # confiance « possible »


def test_component_level_remediation_is_labelled_as_such() -> None:
    components = {c["name"]: c for c in json.loads(render_json(build("full")))["components"]}

    assert components["nginx"]["remediation"]["relation"] == "component"
    assert components["php"]["remediation"]["relation"] == "none"
    assert components["php"]["remediation"]["manual_verification_required"] is True


def test_remediation_caveats_cover_backport_scope_and_unverified_patches() -> None:
    components = {c["name"]: c for c in json.loads(render_json(build("full")))["components"]}
    nginx = " ".join(components["nginx"]["remediation"]["caveats"])
    jquery = " ".join(components["jquery"]["remediation"]["caveats"])

    assert "Patchwork does not check the installed fixes" in nginx
    assert "backport" in nginx
    assert "backport" not in jquery
    assert "does not guarantee the absence of other vulnerabilities" in jquery


def test_confidence_is_never_raised_by_the_report() -> None:
    data = json.loads(render_json(build("full")))

    for finding in data["findings"]:
        assert finding["remediation"]["confidence"] == finding["confidence"]
    possible = [f for f in data["findings"] if f["confidence"] == Confidence.POSSIBLE.value]
    assert possible and all(f["remediation"]["manual_verification_required"] for f in possible)


def test_a_report_can_be_built_with_the_real_knowledge_base() -> None:
    real = RemediationEngine.from_knowledge_base()
    arguments = cases.full()
    report = build_report(engine=real, clock=cases.clock, tool_version="0.1.0", **arguments)

    validator().validate(json.loads(render_json(report)))
    assert report.findings


# --- Secrets et paramètres de requête ----------------------------------------------------------


FORBIDDEN = [
    "SECRET",
    "token=",
    "session=",
    "abc123",
    "key=",
    "user:pw",
    "pw@",
    "utm=",
    "#top",
    "#frag",
    "zzz",
    "Z" * 32,
    "a1b2a1b2a1b2a1b2a1b2a1b2a1b2a1b2",
]


@pytest.mark.parametrize("name", list(cases.CASES))
def test_no_secret_query_string_or_credentials_in_the_report(name: str) -> None:
    rendered = render_json(build(name))

    for forbidden in FORBIDDEN:
        assert forbidden not in rendered, forbidden
    assert "?" not in " ".join(
        part for part in rendered.split('"') if part.startswith(("http://", "https://"))
    )


def test_long_secret_like_values_are_masked() -> None:
    rendered = render_json(build("full"))

    assert MASK in rendered


def test_cookie_values_never_enter_the_report() -> None:
    from patchwork.models import CookieObservation, HttpObservation, ReconObservation

    cookie = CookieObservation("PHPSESSID", "https://lab.example/", None, "/", True, True, "lax")
    observation = ReconObservation(
        HttpObservation("https://lab.example/", 200, (), b"", (), None), (cookie,)
    )

    rendered = render_json(build("full", crawl=CrawlResult((observation,))))

    assert "secretvalue" not in rendered
    assert not hasattr(cookie, "value")


# --- Nettoyage -------------------------------------------------------------------------------


LONG_HOST = "\u00e9" * 254


@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        ("https://user:pw@example.com/a?x=1#f", "https://example.com/a"),
        ("http://example.com:8080/a/b?token=1", "http://example.com:8080/a/b"),
        ("http://[::1]:8080/p?x=1", "http://[::1]:8080/p"),
        ("/js/app.js?key=abc#x", "/js/app.js"),
        ("relative/path?x=1", "relative/path"),
        ("https://example.com", "https://example.com"),
        ("http://[bad/p?x=1", "http://[bad/p"),
        ("http://user:pw@[bad/p?x=1", "http://[bad/p"),
        (f"https://user:pw@{LONG_HOST}/p?x=1", f"https://{LONG_HOST}/p"),
    ],
)
def test_sanitize_url(raw: str, clean: str) -> None:
    assert sanitize_url(raw) == clean


def test_sanitize_text_cleans_urls_and_masks_long_tokens_only_outside_urls() -> None:
    long_host = "https://" + "a" * 40 + ".example/path?q=1"

    assert sanitize_text("voir https://x.example/y?token=abc ici") == "voir https://x.example/y ici"
    assert sanitize_text("clé " + "K" * 40) == f"clé {MASK}"
    assert sanitize_text(long_host) == "https://" + "a" * 40 + ".example/path"
    assert sanitize_text("nginx/1.18.0 (Ubuntu)") == "nginx/1.18.0 (Ubuntu)"


def shown(source: str, detail: str) -> str:
    """What a report shows of a proof."""
    proof = Evidence("https://a.example/", source, detail)
    found = Component("nginx", "1.18.0", (proof,), Confidence.PROBABLE)
    (component,) = build("minimal", components=[found]).components
    return component.evidence[0].detail


JQUERY_FOLDER = "https://a.example/wp-includes/js/jquery"


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("jquery.js?ver=1.12.4-wp", "jquery.js?ver=1.12.4-wp"),
        ("jquery.min.js?token=abc&ver=3.7.1&key=x#top", "jquery.min.js?ver=3.7.1"),
        ("jquery.min.js?ver=3.7.1&ver=3.7.1-secret", "jquery.min.js?ver=3.7.1"),
        ("jquery.min.js?ver=3.7.1-secret", "jquery.min.js"),
        ("jquery.min.js?token=ver=3.7.1", "jquery.min.js"),
        ("jquery-migrate.min.js?ver=3.4.1", "jquery-migrate.min.js"),
    ],
)
def test_the_version_is_the_only_parameter_that_a_report_shows(address, expected) -> None:
    assert shown("html:script-src", f"{JQUERY_FOLDER}/{address}") == f"{JQUERY_FOLDER}/{expected}"


def test_the_version_in_an_address_does_not_bring_its_credentials() -> None:
    address = "https://user:pw@a.example/wp-includes/js/jquery/jquery.js?ver=1.12.4-wp"

    assert shown("html:script-src", address) == f"{JQUERY_FOLDER}/jquery.js?ver=1.12.4-wp"


def test_a_long_piece_of_evidence_is_cut_after_the_secrets_are_masked() -> None:
    ordinary, words = "nginx/1.18.0 " * 15, "ab " * 1000
    assert len(ordinary) == 195 and shown("header:server", ordinary) == ordinary
    assert shown("header:server", words) == words[:199] + "\u2026"
    # Cut first, this secret would have 20 characters left: too few to be masked.
    assert shown("header:server", "." * 179 + " " + "K" * 5000) == "." * 179 + f" {MASK}"
    assert shown("html:asset-url", "/" + "a" * 5000 + "?token=1") == "/" + "a" * 198 + "\u2026"


def long_text(end: str, length: int) -> str:
    """A text whose cleaning leaves few characters before the end, which starts at this length."""
    beginning = "Joomla! 4.4.2 https://a.example/?"
    return beginning + "a" * (length - len(beginning) - 1) + " " + end


@pytest.mark.parametrize(
    "secret",
    ["K" * 32, "K" * 5000, "https://KKKK:KKKK@a.example/"],
    ids=["shortest secret", "long secret", "password"],
)
def test_a_secret_that_is_cut_with_a_long_text_stays_hidden(secret: str) -> None:
    for place in range(min(len(secret), 64) + 1):
        text = shown("html:meta-generator", long_text(secret, 8000 - place))

        assert text.startswith("Joomla! 4.4.2 https://a.example/ ") and "K" not in text


def test_only_the_beginning_of_a_long_text_is_read() -> None:
    assert shown("header:server", long_text("end", 7999)).endswith("/ end")
    assert shown("header:server", long_text("end", 8001)).endswith("/")


def test_schema_command_prints_the_published_schema(capsysbinary) -> None:
    from patchwork.report.export import main

    assert main() == 0
    assert capsysbinary.readouterr().out.decode("utf-8") == render_schema()


def test_schema_command_can_print_the_previous_version(capsysbinary) -> None:
    from patchwork.report.export import main

    assert main(["1"]) == 0
    assert capsysbinary.readouterr().out.decode("utf-8") == render_schema(1)
    assert main(["2"]) == 0
    assert capsysbinary.readouterr().out.decode("utf-8") == render_schema(2)
    assert main(["3"]) == 0
    assert capsysbinary.readouterr().out.decode("utf-8") == render_schema(3)
