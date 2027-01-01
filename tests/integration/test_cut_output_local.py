"""``patchwork scan ... | head``: the reader leaves during the scan, with the real command."""

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration
PAGE = b'<html><head><script src="/js/jquery-3.4.1.min.js"></script></head><body>x</body></html>'
NAMES = ("patchwork-report.html", "patchwork-report.json", "patchwork-report.md")


@pytest.mark.parametrize("unbuffered", ["", "1"])
@pytest.mark.parametrize("cut_errors", [False, True], ids=["stdout", "stdout and stderr"])
@pytest.mark.parametrize(("exposed", "expected"), [(False, 0), (True, 1)])
def test_a_scan_without_a_reader_writes_its_reports_and_keeps_its_code(
    tmp_path: Path, exposed: bool, expected: int, cut_errors: bool, unbuffered: str
) -> None:
    asked, reader_gone = threading.Event(), threading.Event()

    class Site(BaseHTTPRequestHandler):
        server_version, sys_version = "nginx/1.18.0", ""

        def log_message(self, *arguments) -> None:
            return

        def do_GET(self) -> None:
            asked.set()
            reader_gone.wait(60)  # the scan only goes on once its output is cut
            found = {"/": PAGE} | ({"/.git/HEAD": b"ref: refs/heads/main\n"} if exposed else {})
            body = found.get(self.path)
            self.send_response(404 if body is None else 200)
            self.send_header("Content-Type", "text/html" if self.path == "/" else "text/plain")
            self.send_header("Content-Length", str(len(body or b"")))
            self.end_headers()
            self.wfile.write(body or b"")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    out, errors = tmp_path / "out", tmp_path / "errors"
    home = {"HOME": str(tmp_path), "USERPROFILE": str(tmp_path), "PYTHONUNBUFFERED": unbuffered}
    with errors.open("wb") as file:
        process = subprocess.Popen(
            [
                *(sys.executable, "-m", "patchwork", "scan"),
                *(f"http://127.0.0.1:{server.server_port}", "--i-am-authorized"),
                *("--allow-private", "--mode", "active-safe", "--fail-on-exposure"),
                *("--format", "json", "--format", "markdown", "--format", "html"),
                *("--output", str(out)),
            ],
            env={**os.environ, **home},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if cut_errors else file,
        )
        try:
            while not asked.wait(0.2):
                assert process.poll() is None, "the scan sent no request"
            assert process.stdout is not None
            process.stdout.close()
            reader_gone.set()
            code = process.wait(60)
        finally:
            process.kill()
            reader_gone.set()
            server.shutdown()
            server.server_close()

    messages = errors.read_text(encoding="utf-8")
    assert code == expected, messages
    assert sorted(path.name for path in out.iterdir()) == list(NAMES)
    report = json.loads((out / NAMES[1]).read_text(encoding="utf-8"))
    assert [item["name"] for item in report["components"]] == ["jquery", "nginx"]
    assert "error" not in messages.lower()
    assert messages.count("Report written") == (0 if cut_errors else 3)
