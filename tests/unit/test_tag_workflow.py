"""Static analysis of the tag workflow: main only, dry run by default, one tag and one draft."""

import re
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


def test_the_triggers_are_a_push_on_main_and_a_manual_dispatch_with_a_simulation_by_default() -> (
    None
):
    triggers = WORKFLOW.get("on", WORKFLOW.get(True))
    inputs = triggers["workflow_dispatch"]["inputs"]

    assert set(triggers) == {"push", "workflow_dispatch"}
    assert triggers["push"] == {"branches": ["main"]}
    assert inputs["version"]["type"] == "string" and inputs["version"]["required"] is True
    assert inputs["dry_run"]["type"] == "boolean" and inputs["dry_run"]["default"] is True
    head = TEXT.split("jobs:")[0]
    for forbidden in ("pull_request", "schedule", "workflow_run", "workflow_call", "tags:"):
        assert forbidden not in head, forbidden


@pytest.mark.parametrize("job", sorted(JOBS))
def test_every_job_starts_by_refusing_any_ref_other_than_main(job: str) -> None:
    first = steps(job)[0]

    assert first["name"] == "Refuse any run outside main"
    assert 'if [ "$REF" != "refs/heads/main" ]; then' in first["run"] and "exit 1" in first["run"]
    assert (
        '"$EVENT" != "push"' in first["run"] and '"$EVENT" != "workflow_dispatch"' in first["run"]
    )
    assert 'if [ "$REPOSITORY" != "$EXPECTED_REPOSITORY" ]; then' in first["run"]
    assert first["env"]["REF"] == "${{ github.ref }}"


@pytest.mark.parametrize("job", sorted(JOBS))
def test_every_checkout_is_main_with_the_full_history(job: str) -> None:
    checkouts = [item for item in steps(job) if "actions/checkout" in item.get("uses", "")]

    assert len(checkouts) == 1
    options = dict(checkouts[0]["with"])
    if job == "draft-release":  # nothing is pushed with Git
        assert options.pop("persist-credentials") is False
    assert options == {"ref": "main", "fetch-depth": 0}


def test_permissions_are_minimal_and_only_the_jobs_that_create_can_write() -> None:
    assert WORKFLOW["permissions"] == {"contents": "read"}
    assert JOBS["plan"]["permissions"] == {"contents": "read"}
    assert JOBS["create-tag"]["permissions"] == {"contents": "write"}  # pas de pull-requests
    assert JOBS["draft-release"]["permissions"] == {"contents": "write"}
    assert JOBS["create-tag"]["needs"] == "plan"
    condition = JOBS["create-tag"]["if"]
    assert condition == "${{ needs.plan.outputs.action == 'create' && !inputs.dry_run }}"
    assert JOBS["plan"]["outputs"]["action"] == "${{ steps.check.outputs.action }}"
    for job in JOBS.values():
        assert 0 < job["timeout-minutes"] <= 10
    assert WORKFLOW["concurrency"] == {"group": "tag-release", "cancel-in-progress": False}


def test_no_secret_and_no_input_in_a_shell_script() -> None:
    assert "secrets." not in TEXT and "GITHUB_TOKEN" not in TEXT.replace(
        "GITHUB_STEP_SUMMARY", ""
    ).replace("GITHUB_OUTPUT", "")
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
    assert "ref: develop" not in TEXT and "refs/heads/develop" not in TEXT  # jamais depuis develop


def test_the_tag_job_rechecks_everything_and_pins_the_planned_commit() -> None:
    script = steps("create-tag")[-1]["run"]

    assert script.index("tools/release.py check-tag") < script.index("git tag -a")
    assert script.index('git rev-parse HEAD)" != "$PLANNED_SHA"') < script.index("git tag -a")
    assert 'git tag -a "$tag" -m "Version $VERSION" "$PLANNED_SHA"' in script
    assert steps("plan")[-2]["id"] == "check" and "check-tag" in steps("plan")[-2]["run"]


def test_the_release_is_a_draft_on_the_existing_tag_and_is_never_changed_or_published() -> None:
    job, last = JOBS["draft-release"], steps("draft-release")[-1]
    script = last["run"]

    assert job["needs"] == ["plan", "create-tag"]
    assert "if" not in job  # skipped with create-tag: dry run, or tag that already exists
    assert re.findall(r"\bgh (\w+ \S+)", TEXT) == ["api --paginate", "release create"]
    assert 'gh release create "$TAG" --draft --verify-tag --title "$TAG" --notes-file ' in script
    assert script.index("gh api") < script.index("exit 0") < script.index("gh release create")
    for forbidden in ("--draft=", "--prerelease", "--target", "--method", " -X ", "actions: write"):
        assert forbidden not in TEXT, forbidden
    assert TEXT.count("github.token") == 1 and last["env"]["GH_TOKEN"] == "${{ github.token }}"
    assert last["env"]["TAG"] == "${{ needs.plan.outputs.tag }}"
    assert last["env"]["SHA"] == "${{ needs.plan.outputs.sha }}"


def test_it_is_a_separate_workflow_that_the_release_workflow_does_not_call() -> None:
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

    assert "tag.yml" not in release and "git tag" not in release
    assert "release" not in (ROOT / ".github" / "workflows" / "ci.yml").read_text(
        encoding="utf-8"
    ).lower().replace("release/", "")


def test_a_push_reads_the_version_from_the_pushed_commit_and_never_from_outside() -> None:
    check = next(item for item in steps("plan") if item.get("id") == "check")

    assert check["env"]["EVENT"] == "${{ github.event_name }}"
    assert 'tools/release.py auto-tag --sha "$GITHUB_SHA"' in check["run"]
    assert (
        "--version" not in check["run"].split("else")[0]
    )  # la branche push n'a aucune version fournie
    assert 'echo "sha=$GITHUB_SHA"' in check["run"] and "git tag" not in check["run"]


def test_the_creation_job_tags_the_pushed_commit_after_checking_the_decision_again() -> None:
    script = steps("create-tag")[-1]["run"]

    assert script.index("auto-tag") < script.index("git tag -a")
    assert '"${result%% *}" != "create"' in script and 'VERSION="${tag#v}"' in script
    assert 'git tag -a "$tag" -m "Version $VERSION" "$PLANNED_SHA"' in script
    assert "git rev-parse HEAD" in script  # le déclenchement manuel garde son contrôle
    assert steps("create-tag")[-1]["env"]["EVENT"] == "${{ github.event_name }}"
