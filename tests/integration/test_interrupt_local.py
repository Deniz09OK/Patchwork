"""Ctrl+C during a scan, sent to the real command."""

import os
import signal
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

pytestmark = pytest.mark.integration


@pytest.mark.skipif(os.name != "posix", reason="Windows cannot send Ctrl+C to one program")
def test_ctrl_c_stops_the_scan_with_one_line_and_code_130(tmp_path) -> None:
    asked, answered = threading.Event(), threading.Event()

    class Silent(BaseHTTPRequestHandler):
        """A server that receives the request and does not answer."""

        def log_message(self, *arguments) -> None:
            return

        def do_GET(self) -> None:
            asked.set()
            answered.wait(60)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Silent)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    target = f"http://127.0.0.1:{server.server_port}"
    out = tmp_path / "out"
    process = subprocess.Popen(
        [
            *(sys.executable, "-m", "patchwork", "scan", target),
            *("--i-am-authorized", "--allow-private", "--format", "json", "--output", str(out)),
        ],
        env={**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path)},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        assert asked.wait(60), "the scan sent no request"
        process.send_signal(signal.SIGINT)
        stdout, stderr = process.communicate(timeout=30)
    finally:
        process.kill()
        answered.set()
        server.shutdown()
        server.server_close()

    assert process.returncode == 130
    assert stdout == b""
    assert stderr.decode() == (
        f"Authorization confirmed for {target}.\n\nInterrupted: Patchwork stopped before the end.\n"
    )
    assert not out.exists()
