"""The recorded demo and the sample report of ``docs/demo/``: offline checks of the published files.

The version of the sample is the one of the recording: it does not follow the version of Patchwork.
Nothing here depends on a number of CVEs or on an EPSS score, which change with every recording.
"""

import json
import re
from pathlib import Path

import pytest

from patchwork.report.export import load_report

ROOT = Path(__file__).parent.parent.parent
ASSETS = ROOT / "docs" / "demo"
SAMPLE_VERSION = "0.7.1"  # of the recording, on purpose: do not replace it by the current version
MAX_GIF_BYTES = 2_000_000
SUMMARY = "What to do first"
REPORTS = ("patchwork-report.html", "patchwork-report.json", "patchwork-report.md")
COMMAND = "patchwork scan http://127.0.0.1:8082 --i-am-authorized --allow-private"
LOCAL_PATH = re.compile(r"(?<![\w./])/(?:home|Users|root|tmp|opt|vhs)/|[A-Za-z]:\\+Users")


def test_the_images_are_published_and_the_gif_stays_light() -> None:
    gif, png = (ASSETS / "demo.gif").read_bytes(), (ASSETS / "demo.png").read_bytes()

    assert gif.startswith(b"GIF89a")
    assert len(gif) <= MAX_GIF_BYTES
    assert png.startswith(b"\x89PNG\r\n\x1a\n")


def test_the_json_sample_is_a_readable_version_4_report() -> None:
    data = json.loads((ASSETS / "report" / "patchwork-report.json").read_text(encoding="utf-8"))

    load_report(data)  # raises if the sample does not follow its own version of the format
    assert data["schema_version"] == 4
    assert data["tool"] == {"name": "patchwork", "version": SAMPLE_VERSION}
    assert data["scan"]["target"] == "http://127.0.0.1:8082"


@pytest.mark.parametrize("name", REPORTS)
def test_each_report_keeps_its_bytes_and_shows_no_local_path(name: str) -> None:
    raw = (ASSETS / "report" / name).read_bytes()

    assert b"\r" not in raw  # a Windows checkout must not convert the reports
    assert SAMPLE_VERSION in raw.decode("utf-8")
    assert LOCAL_PATH.search(raw.decode("utf-8")) is None


def test_git_never_converts_the_recorded_files() -> None:
    lines = (ASSETS / ".gitattributes").read_text(encoding="utf-8").splitlines()

    assert {"*.gif binary", "*.png binary", "report/* -text", "report/*.md -text"} <= set(lines)


@pytest.mark.parametrize(
    ("name", "switch", "lab"),
    [
        ("README.md", "English | [Français](README.fr.md)", "../../demo/README.md#"),
        ("README.fr.md", "[English](README.md) | Français", "../../demo/README.fr.md#"),
    ],
)
def test_each_readme_describes_the_same_sample(name: str, switch: str, lab: str) -> None:
    text = (ASSETS / name).read_text(encoding="utf-8")

    assert text.splitlines()[2] == switch
    texts = (SAMPLE_VERSION, COMMAND, SUMMARY, "NVD", "EPSS", "CVE-2023-44487", "HTTP/2", lab)
    for expected in texts:
        assert expected in text, expected
    for file in ("demo.gif", "demo.png", *(f"report/{report}" for report in REPORTS)):
        assert f"]({file})" in text, file
