"""Analyse statique du workflow de tag : main seulement, simulation par défaut, sans déplacement."""

from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parent.parent.parent
TAG = ROOT / ".github" / "workflows" / "tag.yml"
WORKFLOW = yaml.safe_load(TAG.read_text(encoding="utf-8"))
JOBS = WORKFLOW["jobs"]
TEXT = TAG.read_text(encoding="utf-8")


def steps(job: str) -> list[dict[str, Any]]:
    return JOBS[job]["steps"]


def test_the_only_trigger_is_a_manual_dispatch_with_a_simulation_by_default() -> None:
    triggers = WORKFLOW.get("on", WORKFLOW.get(True))
    inputs = triggers["workflow_dispatch"]["inputs"]

    assert set(triggers) == {"workflow_dispatch"}
    assert inputs["version"]["type"] == "string" and inputs["version"]["required"] is True
    assert inputs["dry_run"]["type"] == "boolean" and inputs["dry_run"]["default"] is True
    head = TEXT.split("jobs:")[0]
    for forbidden in ("pull_request", "push:", "schedule", "workflow_run", "workflow_call"):
        assert forbidden not in head, forbidden


@pytest.mark.parametrize("job", sorted(JOBS))
def test_every_job_starts_by_refusing_any_ref_other_than_main(job: str) -> None:
    first = steps(job)[0]

    assert "main" in first["name"]
    assert 'if [ "$REF" != "refs/heads/main" ]; then' in first["run"] and "exit 1" in first["run"]
    assert 'if [ "$EVENT" != "workflow_dispatch" ]; then' in first["run"]
    assert 'if [ "$REPOSITORY" != "$EXPECTED_REPOSITORY" ]; then' in first["run"]
    assert first["env"]["REF"] == "${{ github.ref }}"


@pytest.mark.parametrize("job", sorted(JOBS))
def test_every_checkout_is_main_with_the_full_history(job: str) -> None:
    checkouts = [item for item in steps(job) if "actions/checkout" in item.get("uses", "")]

    assert len(checkouts) == 1
    assert checkouts[0]["with"] == {"ref": "main", "fetch-depth": 0}


def test_permissions_are_minimal_and_only_the_tag_job_can_write() -> None:
    assert WORKFLOW["permissions"] == {"contents": "read"}
    assert JOBS["plan"]["permissions"] == {"contents": "read"}
    assert JOBS["create-tag"]["permissions"] == {"contents": "write"}  # pas de pull-requests
    assert JOBS["create-tag"]["needs"] == "plan"
    assert JOBS["create-tag"]["if"] == "${{ !inputs.dry_run }}"
    assert WORKFLOW["concurrency"] == {"group": "tag-release", "cancel-in-progress": False}


def test_no_secret_no_release_and_no_input_in_a_shell_script() -> None:
    assert "secrets." not in TEXT and "GITHUB_TOKEN" not in TEXT.replace(
        "GITHUB_STEP_SUMMARY", ""
    ).replace("GITHUB_OUTPUT", "")
    assert "gh release" not in TEXT and "gh " not in TEXT.replace("github", "")
    for job in JOBS:
        for step in steps(job):
            assert "${{ inputs." not in step.get("run", ""), step["name"]
            assert "${{ github.event" not in step.get("run", ""), step["name"]


def test_a_tag_is_annotated_created_once_and_never_moved_overwritten_or_deleted() -> None:
    for forbidden in (
        "--force", " -f ", "git tag -f", "git tag -d", "git tag --delete", "--delete",
        "push origin :", "+refs", "--force-with-lease", "git update-ref", "git branch",
    ):  # fmt: skip
        assert forbidden not in TEXT, forbidden
    assert TEXT.count("git tag -a") == 1 and "git tag -a" in steps("create-tag")[-1]["run"]
    assert TEXT.count("git push") == 1 and 'git push origin "refs/tags/$tag"' in TEXT
    assert 'test "$(git cat-file -t "$tag")" = "tag"' in TEXT  # annoté, pas léger
    assert "develop" not in TEXT  # jamais depuis develop ni une branche de travail


def test_the_tag_job_rechecks_everything_and_pins_the_planned_commit() -> None:
    script = steps("create-tag")[-1]["run"]

    assert script.index("tools/release.py check-tag") < script.index("git tag -a")
    assert script.index('git rev-parse HEAD)" != "$PLANNED_SHA"') < script.index("git tag -a")
    assert 'git tag -a "$tag" -m "Version $VERSION" "$PLANNED_SHA"' in script
    assert steps("plan")[-2]["id"] == "check" and "check-tag" in steps("plan")[-2]["run"]


def test_it_is_a_separate_workflow_that_the_release_workflow_does_not_call() -> None:
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

    assert "tag.yml" not in release and "git tag" not in release
    assert "release" not in (ROOT / ".github" / "workflows" / "ci.yml").read_text(
        encoding="utf-8"
    ).lower().replace("release/", "")
