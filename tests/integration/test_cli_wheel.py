"""Le CLI installé depuis la wheel écrit les trois formats, hors du dépôt."""

import json
import os
import subprocess
import threading
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from patchwork.report.export import schema_path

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
    assert wheel.name.startswith(f"patchwork-{VERSION}-")
    assert sorted(path.name for path in out.iterdir()) == sorted(NAMES)
    assert REPOSITORY.resolve() not in out.resolve().parents
    assert "nginx — 1.18.0" in first.stdout and "jquery — 3.4.1" in first.stdout
    assert "Rapport écrit" in first.stderr

    data = json.loads((out / NAMES[0]).read_text(encoding="utf-8"))
    Draft202012Validator(json.loads(schema_path().read_bytes())).validate(data)
    assert data["schema_version"] == 2
    assert data["tool"] == {"name": "patchwork", "version": VERSION}
    assert {component["name"] for component in data["components"]} == {"nginx", "jquery"}
    assert data["cve_correlation"]["requested"] is False
    markdown = (out / NAMES[1]).read_text(encoding="utf-8")
    html = (out / NAMES[2]).read_text(encoding="utf-8")
    assert markdown.startswith("# Rapport Patchwork\n")
    assert html.startswith("<!DOCTYPE html>") and "<script" not in html
    assert "Content-Security-Policy" in html

    assert again.returncode == 2  # rien n'est écrasé sans --force
    assert "existe déjà" in again.stderr
    assert forced.returncode == 0
    assert sorted(path.name for path in out.iterdir()) == sorted(NAMES)
