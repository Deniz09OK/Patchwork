"""Le CLI installé depuis la wheel écrit les trois formats, hors du dépôt."""

import json
import os
import subprocess
import threading
import tomllib
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from patchwork.report.export import schema_path

pytestmark = pytest.mark.usefixtures("private_home")

REPOSITORY = Path(__file__).parent.parent.parent
VERSION = tomllib.loads((REPOSITORY / "pyproject.toml").read_text(encoding="utf-8"))["project"][
    "version"
]
NAMES = ("patchwork-report.json", "patchwork-report.md", "patchwork-report.html")
PAGE = b'<html><head><script src="/js/jquery-3.4.1.min.js"></script></head></html>'


class Target(BaseHTTPRequestHandler):
    server_version = "nginx/1.18.0"
    sys_version = ""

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
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)


def run_installed(wheel: Path, neutral: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["uv", "run", "--no-project", "--with", str(wheel), "patchwork", *arguments],  # noqa: S607
        cwd=neutral,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        timeout=300,
        check=False,
    )


@pytest.mark.integration
def test_installed_cli_writes_the_three_formats_outside_the_repository(
    wheel: Path, tmp_path: Path
) -> None:
    neutral = tmp_path / "neutral"
    neutral.mkdir()
    out = tmp_path / "rapports"
    server = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    arguments = [
        "scan", f"http://127.0.0.1:{server.server_port}", "--i-am-authorized", "--allow-private",
        "--format", "json", "--format", "markdown", "--format", "html", "--output", str(out),
    ]  # fmt: skip
    try:
        version = run_installed(wheel, neutral, "--version")
        first = run_installed(wheel, neutral, *arguments)
        again = run_installed(wheel, neutral, *arguments)
        forced = run_installed(wheel, neutral, *arguments, "--force")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert first.returncode == 0, first.stderr
    assert (
        version.stdout.strip() == f"patchwork {VERSION}"
    )  # lue depuis les métadonnées de la wheel
    assert wheel.name.startswith(f"patchwork_scan-{VERSION}-")  # distribution « patchwork-scan »
    assert sorted(path.name for path in out.iterdir()) == sorted(NAMES)
    assert REPOSITORY.resolve() not in out.resolve().parents
    assert "nginx - 1.18.0" in first.stdout and "jquery - 3.4.1" in first.stdout
    assert "Report written" in first.stderr

    data = json.loads((out / NAMES[0]).read_text(encoding="utf-8"))
    Draft202012Validator(json.loads(schema_path().read_bytes())).validate(data)
    assert data["schema_version"] == 4
    assert data["ai"]["status"] == "not_requested"  # le CLI ne demande jamais l'IA
    assert data["tool"] == {"name": "patchwork", "version": VERSION}
    assert {component["name"] for component in data["components"]} == {"nginx", "jquery"}
    assert data["cve_correlation"]["requested"] is False
    markdown = (out / NAMES[1]).read_text(encoding="utf-8")
    html = (out / NAMES[2]).read_text(encoding="utf-8")
    assert markdown.startswith("# Patchwork report\n")
    assert html.startswith("<!DOCTYPE html>") and "<script" not in html
    assert "Content-Security-Policy" in html

    assert again.returncode == 2  # rien n'est écrasé sans --force
    assert "already exists" in again.stderr
    assert forced.returncode == 0
    assert sorted(path.name for path in out.iterdir()) == sorted(NAMES)


@pytest.mark.integration
def test_the_installed_command_gives_code_3_on_an_unexpected_error(
    wheel: Path, tmp_path: Path, monkeypatch
) -> None:
    with zipfile.ZipFile(wheel) as archive:
        name = next(item for item in archive.namelist() if item.endswith("/entry_points.txt"))
        entries = archive.read(name).decode().splitlines()
    # Loaded by Python on start, before the command: the import of the CLI then fails.
    (tmp_path / "sitecustomize.py").write_text(
        "import sys\n"
        "class Refuse:\n"
        "    def find_spec(self, name, path=None, target=None):\n"
        "        if name == 'patchwork.cli':\n"
        "            raise RuntimeError('PAGE-EXCERPT')\n"
        "sys.meta_path.insert(0, Refuse())\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    monkeypatch.delenv("PATCHWORK_DEBUG", raising=False)

    result = run_installed(wheel, tmp_path, "--version")

    assert "patchwork = patchwork.__main__:main" in entries
    assert "patchwork-scan = patchwork.__main__:main" in entries
    assert result.returncode == 3, result.stderr
    assert "Unexpected error" in result.stderr and "RuntimeError" in result.stderr
    assert "PAGE-EXCERPT" not in result.stdout + result.stderr


class ExposedLab(BaseHTTPRequestHandler):
    """Laboratoire local qui expose les trois éléments du catalogue de sondes."""

    server_version = "nginx/1.18.0"
    sys_version = ""
    hits: list[str] = []  # noqa: RUF012

    def log_message(self, *args) -> None:
        return

    def do_GET(self) -> None:
        type(self).hits.append(self.path)
        if self.path == "/.git/HEAD":
            body, kind = b"ref: refs/heads/s3cr3t-branch\n", "text/plain"
        elif self.path == "/server-status":
            body, kind = (
                b"<html><head><title>Apache Status</title></head><body>"
                b"<h1>Apache Server Status for s3cr3t.lab (via 127.0.0.1)</h1></body></html>",
                "text/html",
            )
        elif self.path == "/":
            body, kind = (
                b"<html><head><title>Index of /</title></head><body><h1>Index of /</h1><pre>"
                b'<a href="../">../</a></pre></body></html>',
                "text/html",
            )
        else:
            body, kind = b"", "text/plain"
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.mark.integration
def test_installed_cli_runs_the_active_mode_outside_the_repository(
    wheel: Path, tmp_path: Path
) -> None:
    neutral = tmp_path / "neutral"
    neutral.mkdir()
    out = tmp_path / "rapports"
    ExposedLab.hits = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), ExposedLab)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = [
        "scan",
        f"http://127.0.0.1:{server.server_port}",
        "--i-am-authorized",
        "--allow-private",
    ]
    try:
        passive = run_installed(wheel, neutral, *base)
        passive_hits = list(ExposedLab.hits)
        ExposedLab.hits.clear()
        active = run_installed(
            wheel, neutral, *base, "--mode", "active-safe", "--fail-on-exposure",
            "--format", "json", "--format", "markdown", "--format", "html", "--output", str(out),
        )  # fmt: skip
        refused = run_installed(wheel, neutral, "scan", "http://10.0.0.5:8080", "--i-am-authorized",
                                "--allow-private", "--mode", "active-safe")  # fmt: skip
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert passive.returncode == 0, passive.stderr
    assert "/.git/HEAD" not in passive_hits and "/server-status" not in passive_hits
    assert active.returncode == 1, active.stderr  # exposition confirmée avec --fail-on-exposure
    assert ExposedLab.hits[-3:] == ["/.git/HEAD", "/server-status", "/"]
    data = json.loads((out / NAMES[0]).read_text(encoding="utf-8"))
    Draft202012Validator(json.loads(schema_path().read_bytes())).validate(data)
    assert data["scan"]["mode"] == "active-safe"
    assert data["ownership"]["status"] == "loopback_exempt"
    assert [item["outcome"] for item in data["probes"]["results"]] == ["exposed"] * 3
    assert data["tool"]["version"] == VERSION
    for name in NAMES:
        assert "s3cr3t" not in (out / name).read_text(encoding="utf-8").lower()
    assert "s3cr3t" not in (active.stdout + active.stderr).lower()
    assert refused.returncode == 2  # IP privée non loopback : pas de preuve, rien n'est envoyé
    assert REPOSITORY.resolve() not in out.resolve().parents
