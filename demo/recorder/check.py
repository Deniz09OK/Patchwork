"""Checks the recording of the terminal demo, inside the recorder container.

    python check.py check FOLDER VERSION   every invariant; exit code 1 if one fails
    python check.py text FOLDER            the last screen of the recording

Only what must stay true whatever the public data says is checked: never a number of CVEs nor an
EPSS score. Standard library only; the tests run it offline on fake recordings.
"""

import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path

MAX_GIF_BYTES = 2_000_000
REPORTS = ("patchwork-report.html", "patchwork-report.json", "patchwork-report.md")
VERSIONS = {"nginx": "1.18.0", "jquery": "3.4.1"}
PROBES = {"git-head": "exposed", "directory-listing": "exposed", "server-status": "not_exposed"}
# Folders of a person or of the container: the recording must show none.
PRIVATE_PATH = re.compile(r"(?<![\w.])/(?:home|Users|root|tmp|opt)/|[A-Za-z]:[\\/]+Users", re.ASCII)
_SEPARATOR = re.compile(r"^─{20,}$", re.MULTILINE)


def last_screen(text: str) -> str:
    """The last screen of the VHS text output that shows the end of the scan."""
    screens = [screen.strip("\n") for screen in _SEPARATOR.split(text)]
    ended = [screen for screen in screens if "Report written:" in screen]
    return ended[-1].rstrip() if ended else ""


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def checks(folder: Path, version: str) -> Iterator[tuple[bool, str]]:
    """Each invariant, as ``(holds, description)``."""
    yield _read(folder / "exit-code").strip() == "0", "the recorded scan exited with code 0"

    gif, png = folder / "demo.gif", folder / "demo.png"
    data = gif.read_bytes() if gif.is_file() else b""
    yield data.startswith(b"GIF8"), "demo.gif is a GIF"
    yield 0 < len(data) <= MAX_GIF_BYTES, f"demo.gif: {len(data)} bytes, at most {MAX_GIF_BYTES}"
    yield png.is_file() and png.read_bytes().startswith(b"\x89PNG"), "demo.png is a PNG"
    texts = {name: _read(folder / "report" / name) for name in REPORTS}
    yield all(texts.values()), "the HTML, JSON and Markdown reports are written"

    screen = last_screen(_read(folder / "demo.txt"))
    yield f"patchwork {version}\n" in screen, f"the version shown is {version}"
    yield screen.count("Report written:") == len(REPORTS), "the end of the scan is on screen"
    yield "Traceback" not in screen, "no crash is shown"

    try:
        report = json.loads(texts["patchwork-report.json"])
        components = {item["name"]: item["version"] for item in report["components"]}
        probes = {item["id"]: item["outcome"] for item in report["probes"]["results"]}
        yield report["scan"]["mode"] == "active-safe", "the scan ran in active-safe mode"
        yield report["cve_correlation"]["complete"] is True, "the CVE correlation is complete"
        yield components == VERSIONS, "nginx 1.18.0 and jquery 3.4.1 are detected"
        yield probes == PROBES, "two probes out of three are exposed"
    except (ValueError, KeyError, TypeError):
        yield False, "the JSON report is readable"

    private = [
        name for name, text in {**texts, "demo.txt": screen}.items() if PRIVATE_PATH.search(text)
    ]
    yield not private, "no private path" + (f": found in {', '.join(private)}" if private else "")


def main(arguments: list[str]) -> int:
    if len(arguments) == 2 and arguments[0] == "text":
        print(last_screen(_read(Path(arguments[1]) / "demo.txt")))
        return 0
    if len(arguments) != 3 or arguments[0] != "check":
        print("usage: check.py check FOLDER VERSION | text FOLDER", file=sys.stderr)
        return 2
    failed = False
    for holds, description in checks(Path(arguments[1]), arguments[2]):
        print(("ok    " if holds else "FAIL  ") + description)
        failed = failed or not holds
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
