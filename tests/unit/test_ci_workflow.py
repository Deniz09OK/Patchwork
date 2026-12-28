"""Static analysis of ``ci.yml``: the rules that would stop being applied without any red test."""

import tomllib
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).parent.parent.parent
CI = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
JOBS: dict[str, dict[str, Any]] = CI["jobs"]


def commands(job: str) -> list[str]:
    """The commands of a job, in order."""
    return [step["run"].strip() for step in JOBS[job]["steps"] if "run" in step]


def test_the_ci_fails_when_less_than_85_percent_of_the_code_is_covered() -> None:
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    assert "uv run pytest --cov-fail-under=85" in commands("quality")
    # In pyproject.toml, the limit would fail every local run of a few tests.
    assert "cov-fail-under" not in config["tool"]["pytest"]["ini_options"]["addopts"]


def test_the_checks_that_the_protection_of_main_requires_keep_their_names() -> None:
    job = JOBS["quality"]
    systems = job["strategy"]["matrix"]["os"]

    assert {job["name"].replace("${{ matrix.os }}", system) for system in systems} == {
        "Quality (ubuntu-latest)",
        "Quality (windows-latest)",
    }


def test_no_checkout_of_the_ci_leaves_its_token_on_the_disk() -> None:
    checkouts = [
        step
        for job in JOBS.values()
        for step in job["steps"]
        if step.get("uses", "").startswith("actions/checkout@")
    ]

    assert len(checkouts) == len(JOBS)
    for step in checkouts:
        assert step["with"]["persist-credentials"] is False


def test_the_newer_pythons_run_the_suite_and_the_ci_checks_the_version_first() -> None:
    # ``.python-version`` asks for 3.12: without the check, uv could test 3.12 three times.
    assert (ROOT / ".python-version").read_text(encoding="utf-8").strip() == "3.12"
    assert commands("newer-python") == [
        "uv sync --frozen",
        'uv run python --version | grep -F "Python $EXPECTED."',
        "uv run pytest --no-cov",
    ]
    check = next(step for step in JOBS["newer-python"]["steps"] if "env" in step)
    assert check["env"] == {"EXPECTED": "${{ matrix.python }}"}
