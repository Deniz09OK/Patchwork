"""Scénarios complets : cible locale et fausses API NVD, KEV et EPSS (aucun accès public)."""

import hashlib
import json
import socket
import sqlite3
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from jsonschema import Draft202012Validator
from typer.testing import CliRunner

from patchwork.cli import app
from patchwork.cve.enrichment import EPSSClient, KEVClient
from patchwork.cve.nvd import NVDClient
from patchwork.report.export import schema_path

pytestmark = pytest.mark.integration

runner = CliRunner()
NAMES = ("patchwork-report.json", "patchwork-report.md", "patchwork-report.html")
PAGE = b'<html><head><script src="/js/jquery-3.4.1.min.js"></script></head><body>x</body></html>'
CVES = {"nginx": ("CVE-2026-1001", 9.8), "jquery": ("CVE-2026-1002", 7.5)}
REFERENCE = Path(__file__).parent.parent / "fixtures" / "reference" / "nvd.json"
#: Real records for PHP 8.1.28: only for Windows and in KEV, without a version, then a sure one.
PHP_CVES = ["CVE-2024-4577", "CVE-2007-3205", "CVE-2024-9026"]


def serve(handler: type[BaseHTTPRequestHandler]) -> Iterator[ThreadingHTTPServer]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


class Target(BaseHTTPRequestHandler):
    server_version = "nginx/1.18.0"
    sys_version = ""
    page = PAGE

    def log_message(self, *args) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/robots.txt":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(self.page)))
        self.end_headers()
        self.wfile.write(self.page)


class ManyVersions(Target):
    """The branch of a server, and twelve versions of one library."""

    server_version = "nginx/1.18"
    page = b"".join(b'<script src="/jquery-3.%d.0.js"></script>' % number for number in range(12))


class PhpTarget(Target):
    """A server that gives the version of PHP."""

    page = b"<html><body>x</body></html>"

    def end_headers(self) -> None:
        self.send_header("X-Powered-By", "PHP/8.1.28")
        super().end_headers()


def php_records() -> dict:
    items = json.loads(REFERENCE.read_text(encoding="utf-8"))["vulnerabilities"]
    kept = {item["cve"]["id"]: item for item in items if item["cve"]["id"] in PHP_CVES}
    return {
        "resultsPerPage": len(kept),
        "startIndex": 0,
        "totalResults": len(kept),
        "vulnerabilities": [kept[cve_id] for cve_id in PHP_CVES],
    }


class FakeApis(BaseHTTPRequestHandler):
    """Une même fausse API pour NVD, KEV et EPSS ; les pannes se règlent par source."""

    statuses: dict[str, int] = {}
    failing_products: set[str] = set()
    requests: list[tuple[str, str]] = []

    def log_message(self, *args) -> None:
        return

    def do_GET(self) -> None:
        url = urlparse(self.path)
        query = parse_qs(url.query)
        if url.path.startswith("/rest/json/cves"):
            source, product = "nvd", query["cpeName"][0].split(":")[4]
        elif "known_exploited" in url.path:
            source, product = "kev", ""
        else:
            source, product = "epss", ""
        type(self).requests.append((source, product))
        status = type(self).statuses.get(source, 200)
        if product in type(self).failing_products:
            status = 503
        name = "nginx" if product == "nginx_open_source" else product  # one CVE for two products
        if source == "nvd" and name not in {*CVES, "php"}:
            status = 404
        if status != 200:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if product == "php":
            body = php_records()
        elif source == "nvd":
            cve_id, score = CVES[name]
            vendor = {"nginx": "f5", "jquery": "jquery"}[name]
            criteria = f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*"
            body = {
                "resultsPerPage": 1,
                "startIndex": 0,
                "totalResults": 1,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": cve_id,
                            "descriptions": [{"lang": "en", "value": f"Fausse CVE {cve_id}"}],
                            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score}}]},
                            "configurations": [
                                {
                                    "nodes": [
                                        {
                                            "operator": "OR",
                                            "cpeMatch": [
                                                {
                                                    "vulnerable": True,
                                                    "criteria": criteria,
                                                    "versionEndExcluding": "99",
                                                }
                                            ],
                                        }
                                    ]
                                }
                            ],
                        }
                    }
                ],
            }
        elif source == "kev":
            body = {"vulnerabilities": [{"cveID": "CVE-2026-1001"}, {"cveID": PHP_CVES[0]}]}
        else:
            ids = query["cve"][0].split(",")
            body = {"data": [{"cve": cve_id, "epss": "0.5"} for cve_id in ids]}
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture
def target() -> Iterator[ThreadingHTTPServer]:
    yield from serve(Target)


@pytest.fixture
def php_target() -> Iterator[ThreadingHTTPServer]:
    yield from serve(PhpTarget)


@pytest.fixture
def many_versions() -> Iterator[ThreadingHTTPServer]:
    yield from serve(ManyVersions)


@pytest.fixture
def apis() -> Iterator[ThreadingHTTPServer]:
    FakeApis.statuses = {}
    FakeApis.failing_products = set()
    FakeApis.requests = []
    yield from serve(FakeApis)


@pytest.fixture(autouse=True)
def no_public_network(monkeypatch, tmp_path) -> None:
    """Aucune résolution DNS publique : seules les adresses locales sont joignables."""
    real = socket.getaddrinfo

    def guarded(host, *args, **kwargs):
        if host not in {"127.0.0.1", "localhost"}:
            raise OSError(f"résolution bloquée pendant les tests : {host}")
        return real(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", guarded)
    monkeypatch.setattr("patchwork.cli.CACHE_PATH", tmp_path / "cache.sqlite3")
    monkeypatch.setattr("patchwork.cve.nvd.INTERVAL_WITHOUT_API_KEY_SECONDS", 0.0)
    monkeypatch.setattr(EPSSClient, "min_interval_seconds", 0.0)
    monkeypatch.setattr("patchwork.cve.http.INITIAL_BACKOFF_SECONDS", 0.0)
    monkeypatch.delenv("NVD_API_KEY", raising=False)


def point_clients_at(monkeypatch, port: int) -> None:
    origin = f"http://127.0.0.1:{port}"
    for client in (NVDClient, KEVClient, EPSSClient):
        monkeypatch.setattr(client, "origin", origin)


def scan(
    target: ThreadingHTTPServer, out: Path, *arguments: str
) -> tuple[int, str, str, dict | None]:
    result = runner.invoke(
        app,
        [
            "scan", f"http://127.0.0.1:{target.server_port}", "--i-am-authorized",
            "--allow-private", "--check-cve", "--output", str(out),
            "--format", "json", "--format", "markdown", "--format", "html", *arguments,
        ],
    )  # fmt: skip
    report = out / NAMES[0]
    data = json.loads(report.read_text(encoding="utf-8")) if report.exists() else None
    return result.exit_code, result.stdout, result.stderr, data


def valid_against_schema(data: dict) -> None:
    schema = json.loads(schema_path().read_bytes().decode("utf-8"))
    Draft202012Validator(schema).validate(data)


def test_nominal_scan_writes_three_consistent_reports(target, apis, monkeypatch, tmp_path) -> None:
    point_clients_at(monkeypatch, apis.server_port)

    code, stdout, stderr, data = scan(target, tmp_path / "out")

    assert code == 0, stderr
    assert sorted(path.name for path in (tmp_path / "out").iterdir()) == sorted(NAMES)
    valid_against_schema(data)
    assert [finding["id"] for finding in data["findings"]] == ["CVE-2026-1001", "CVE-2026-1002"]
    assert data["findings"][0]["kev"] is True and data["findings"][1]["kev"] is False
    assert data["findings"][0]["epss"] == 0.5
    assert {s["status"] for s in data["cve_correlation"]["sources"].values()} == {"fresh"}
    assert data["scan"]["pages_explored"] == 1 and data["scan"]["allow_private"] is True
    for line in stdout.splitlines():
        if line.startswith("CVE-"):
            assert line.split(" - ")[0] in {"CVE-2026-1001", "CVE-2026-1002"}
    markdown = (tmp_path / "out" / NAMES[1]).read_text(encoding="utf-8")
    html = (tmp_path / "out" / NAMES[2]).read_text(encoding="utf-8")
    for finding in data["findings"]:
        assert f"### {finding['id']} on" in markdown and finding["id"] in html
    # Seules les fausses API locales ont été interrogées.
    assert {source for source, _ in FakeApis.requests} == {"nvd", "kev", "epss"}
    asked = [product for source, product in FakeApis.requests if source == "nvd"]
    assert sorted(asked) == ["jquery", "nginx", "nginx_open_source"]
    assert len(FakeApis.requests) == 5


def test_every_line_of_a_complete_scan_is_in_ascii(php_target, apis, monkeypatch, tmp_path) -> None:
    point_clients_at(monkeypatch, apis.server_port)
    monkeypatch.chdir(tmp_path)  # the name of this folder is not a text of Patchwork

    code, stdout, stderr, _ = scan(php_target, Path("out"), "--mode", "active-safe")

    assert code == 0, stderr
    lines = stdout + stderr
    for expected in (
        "nginx - 1.18.0 - confidence: probable",
        "CVE-2026-1001 - nginx 1.18.0 - critical - priority ",
        " - KEV - EPSS 0.500 - confidence: probable\n",
        " - confidence: possible (to be verified manually) - NVD ",
        "Probe git-head - not_exposed - ",
        "Report written: ",
    ):
        assert expected in lines
    assert [line for line in lines.splitlines() if not line.isascii()] == []


def test_a_cve_to_be_verified_is_told_everywhere_and_never_counts(
    php_target, apis, monkeypatch, tmp_path
) -> None:
    point_clients_at(monkeypatch, apis.server_port)
    monkeypatch.setitem(CVES, "nginx", ("CVE-2026-1001", 3.9))

    code, stdout, stderr, data = scan(php_target, tmp_path / "out", "--fail-on", "medium")
    low = scan(php_target, tmp_path / "low", "--fail-on", "low")[0]

    order = ["CVE-2026-1001", "CVE-2024-9026", "CVE-2024-4577", "CVE-2007-3205"]
    reasons = [
        "NVD limits this CVE to an operating system that Patchwork does not detect: windows",
        "NVD does not say which versions of php this CVE affects",
    ]
    assert (code, low) == (0, 1), stderr
    valid_against_schema(data)
    lines = [line for line in stdout.splitlines() if line.startswith("CVE-")]
    assert [line.split(" ")[0] for line in lines] == order
    assert [line.count("to be verified manually") for line in lines] == [0, 0, 1, 1]
    assert [item["id"] for item in data["findings"]] == order
    assert data["findings"][2]["priority"]["value"] > data["findings"][0]["priority"]["value"]
    for line, item, reason in zip(lines[2:], data["findings"][2:], reasons, strict=True):
        assert line.endswith(f" - {reason}")
        assert item["confidence"] == "possible"
        assert item["remediation"]["caveats"][0] == f"{reason}."
    for name in NAMES[1:]:
        report = (tmp_path / "out" / name).read_text(encoding="utf-8")
        places = [report.index(f"{cve_id} on ") for cve_id in order]
        assert places == sorted(places)
        assert places[2] < report.index(f"{reasons[0]}.") < places[3]
        assert places[3] < report.index(f"{reasons[1]}.")


def test_a_partial_version_and_the_limit_of_versions_are_told_everywhere(
    many_versions, apis, monkeypatch, tmp_path
) -> None:
    point_clients_at(monkeypatch, apis.server_port)

    code, stdout, stderr, data = scan(many_versions, tmp_path / "out")

    reason = "More than 10 different versions of jquery were found: the next ones were ignored."
    kept = [f"3.{number}.0" for number in range(10)]
    assert code == 3
    valid_against_schema(data)
    assert [(item["name"], item["version"], item["cve_check"]) for item in data["components"]] == [
        *(("jquery", version, "assessed") for version in kept),
        ("nginx", "1.18", "not_applicable"),
    ]
    assert [item["component"]["version"] for item in data["findings"]] == kept
    assert [product for source, product in FakeApis.requests if source == "nvd"] == ["jquery"] * 10
    assert "nginx - 1.18 (partial version) - confidence: probable" in stdout
    assert stderr.count(reason) == 1
    assert data["scan"]["crawl_interrupted"] is True
    assert [item["message"] for item in data["scan"]["pages_not_explored"]] == [reason]
    for name in NAMES[1:]:
        report = (tmp_path / "out" / name).read_text(encoding="utf-8")
        assert reason in report and "(partial version)" in report


def test_kev_and_epss_outage_keeps_the_correlation_and_marks_the_reports(
    target, apis, monkeypatch, tmp_path
) -> None:
    point_clients_at(monkeypatch, apis.server_port)
    FakeApis.statuses = {"kev": 500, "epss": 503}

    code, _, stderr, data = scan(target, tmp_path / "out")

    assert code == 0
    valid_against_schema(data)
    sources = data["cve_correlation"]["sources"]
    assert sources["kev"]["status"] == "unavailable" and sources["epss"]["status"] == "unavailable"
    assert all(f["kev"] is None and f["epss"] is None for f in data["findings"])
    assert all(f["priority"]["complete"] is False for f in data["findings"])
    assert "UNAVAILABLE" in (tmp_path / "out" / NAMES[1]).read_text(encoding="utf-8")
    assert "incomplete priority" in (tmp_path / "out" / NAMES[2]).read_text(encoding="utf-8")
    assert "Warning: CISA KEV unavailable" in stderr
    assert sum(1 for source, _ in FakeApis.requests if source == "kev") == 4  # tentatives bornées


def test_stale_cache_is_used_only_when_allowed_and_is_flagged(
    target, apis, monkeypatch, tmp_path
) -> None:
    point_clients_at(monkeypatch, apis.server_port)
    assert scan(target, tmp_path / "first")[0] == 0
    with sqlite3.connect(tmp_path / "cache.sqlite3") as connection:
        connection.execute("UPDATE responses SET fetched_at = fetched_at - 259200")
    FakeApis.statuses = {"nvd": 503, "kev": 503, "epss": 503}  # sources en panne

    refused = scan(target, tmp_path / "refused")
    allowed = scan(target, tmp_path / "allowed", "--allow-stale-cache")

    assert refused[0] == 3
    assert refused[3]["cve_correlation"]["sources"]["nvd"]["status"] == "unavailable"
    assert allowed[0] == 0
    sources = allowed[3]["cve_correlation"]["sources"]
    assert {sources[name]["status"] for name in ("nvd", "kev", "epss")} == {"stale"}
    assert all(sources[name]["stale_since"] for name in sources)
    assert "STALE" in (tmp_path / "allowed" / NAMES[1]).read_text(encoding="utf-8")
    assert "stale NVD data" in allowed[2]


def test_partial_correlation_exits_with_3_and_still_writes_reports(
    target, apis, monkeypatch, tmp_path
) -> None:
    point_clients_at(monkeypatch, apis.server_port)
    FakeApis.failing_products = {"jquery"}

    code, _, _, data = scan(target, tmp_path / "out", "--fail-on", "low")

    assert code == 3  # le scan partiel l'emporte sur le seuil
    assert data["cve_correlation"]["complete"] is False
    assert data["cve_correlation"]["unassessed_components"] == [
        {"name": "jquery", "version": "3.4.1"}
    ]
    assert [f["id"] for f in data["findings"]] == ["CVE-2026-1001"]
    assert (tmp_path / "out" / NAMES[2]).is_file()


@pytest.mark.parametrize(("threshold", "code"), [("critical", 1), ("high", 1), ("low", 1)])
def test_fail_on_threshold_with_real_correlation(
    target, apis, monkeypatch, tmp_path, threshold, code
) -> None:
    point_clients_at(monkeypatch, apis.server_port)

    result = scan(target, tmp_path / "out", "--fail-on", threshold)

    assert result[0] == code
    assert (tmp_path / "out" / NAMES[0]).is_file()  # rapports écrits avant la sortie en code 1


def test_fail_on_above_every_score_exits_with_0(target, apis, monkeypatch, tmp_path) -> None:
    point_clients_at(monkeypatch, apis.server_port)
    CVES["nginx"] = ("CVE-2026-1001", 7.2)
    try:
        code = scan(target, tmp_path / "out", "--fail-on", "critical")[0]
    finally:
        CVES["nginx"] = ("CVE-2026-1001", 9.8)

    assert code == 0


def test_the_report_files_are_byte_identical_between_two_identical_scans_except_the_clock(
    target, apis, monkeypatch, tmp_path
) -> None:
    point_clients_at(monkeypatch, apis.server_port)
    scan(target, tmp_path / "a")
    scan(target, tmp_path / "b")

    def stable(path: Path) -> str:
        text = path.read_text(encoding="utf-8")
        return "\n".join(
            line
            for line in text.splitlines()
            if "generated_at" not in line and "Generated on" not in line
        )

    for name in NAMES:
        assert (
            hashlib.sha256(stable(tmp_path / "a" / name).encode()).hexdigest()
            == hashlib.sha256(stable(tmp_path / "b" / name).encode()).hexdigest()
        )


def test_no_public_resolution_is_possible_during_these_tests() -> None:
    with pytest.raises(OSError, match="résolution bloquée"):
        socket.getaddrinfo("services.nvd.nist.gov", 443)
    assert NVDClient.origin == "https://services.nvd.nist.gov"  # restauré après chaque test
