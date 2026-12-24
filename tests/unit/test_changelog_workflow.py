"""Analyse statique du workflow « Changelog develop » : develop seulement, droits minimaux."""

from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parent.parent.parent
CHANGELOG = ROOT / ".github" / "workflows" / "changelog.yml"


def load() -> dict[str, Any]:
    data = yaml.safe_load(CHANGELOG.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def triggers(data: dict[str, Any]) -> dict[str, Any]:
    return data.get("on", data.get(True))  # YAML 1.1 lit « on » comme le booléen True


def steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    return job["steps"]


@pytest.fixture(scope="module")
def workflow() -> dict[str, Any]:
    return load()


@pytest.fixture(scope="module")
def text() -> str:
    return CHANGELOG.read_text(encoding="utf-8")


def test_it_only_runs_on_push_to_develop_or_a_manual_dispatch(workflow: dict[str, Any]) -> None:
    on = triggers(workflow)

    assert set(on) == {"push", "workflow_dispatch"}
    assert on["push"] == {"branches": ["develop"]}
    inputs = on["workflow_dispatch"]["inputs"]
    assert set(inputs) == {"dry_run"}
    assert inputs["dry_run"]["type"] == "boolean" and inputs["dry_run"]["default"] is True


def test_no_dangerous_trigger_is_used(text: str) -> None:
    header = text.split("jobs:")[0]

    for forbidden in (
        "pull_request",
        "pull_request_target",
        "schedule",
        "workflow_run",
        "workflow_call",
        "tags:",
    ):
        assert forbidden not in header, forbidden


def test_runs_never_overlap_and_are_never_cancelled(workflow: dict[str, Any]) -> None:
    assert workflow["concurrency"] == {"group": "changelog-develop", "cancel-in-progress": False}


def test_permissions_are_read_only_except_for_the_job_that_pushes(
    workflow: dict[str, Any],
) -> None:
    jobs = workflow["jobs"]

    assert workflow["permissions"] == {"contents": "read"}
    assert jobs["plan"]["permissions"] == {"contents": "read"}
    assert jobs["commit"]["permissions"] == {"contents": "write"}
    assert jobs["commit"]["needs"] == "plan"
    assert "add" in jobs["commit"]["if"] and "dry_run" in jobs["commit"]["if"]


def test_every_job_has_a_short_timeout(workflow: dict[str, Any]) -> None:
    for job in workflow["jobs"].values():
        assert 0 < job["timeout-minutes"] <= 10


@pytest.mark.parametrize("job", ["plan", "commit"])
def test_every_job_starts_by_refusing_any_other_ref_event_or_repository(
    workflow: dict[str, Any], job: str
) -> None:
    first = steps(workflow["jobs"][job])[0]
    script = first["run"]

    assert first["name"] == "Refuse any run outside develop"
    assert 'if [ "$REF" != "refs/heads/develop" ]; then' in script and "exit 1" in script
    assert '"$EVENT" != "push"' in script and '"$EVENT" != "workflow_dispatch"' in script
    assert 'if [ "$REPOSITORY" != "$EXPECTED_REPOSITORY" ]; then' in script
    assert first["env"]["REF"] == "${{ github.ref }}"
    assert workflow["env"]["EXPECTED_REPOSITORY"] == "Deniz09OK/Patchwork"


@pytest.mark.parametrize("job", ["plan", "commit"])
def test_every_checkout_is_on_the_commit_that_triggered_the_run(
    workflow: dict[str, Any], job: str
) -> None:
    checkouts = [i for i in steps(workflow["jobs"][job]) if "actions/checkout" in i.get("uses", "")]

    assert len(checkouts) == 1 and checkouts[0]["with"]["ref"] == "${{ github.sha }}"
    assert checkouts[0]["with"]["fetch-depth"] in (2, 0)


def test_the_read_only_job_does_not_keep_the_token(workflow: dict[str, Any]) -> None:
    checkout = next(i for i in steps(workflow["jobs"]["plan"]) if "checkout" in i.get("uses", ""))

    assert checkout["with"]["persist-credentials"] is False


def test_untrusted_values_never_reach_a_script_text(workflow: dict[str, Any]) -> None:
    for job in workflow["jobs"].values():
        for step in steps(job):
            script = step.get("run", "")
            for expression in (
                "${{ inputs.",
                "${{ github.event",
                "${{ github.head_ref",
                "${{ steps.",
                "${{ needs.",
            ):
                assert expression not in script, (step.get("name"), expression)


def test_no_secret_only_the_ephemeral_repository_token(text: str) -> None:
    assert "secrets." not in text
    assert "GITHUB_TOKEN" not in text.replace("GITHUB_STEP_SUMMARY", "").replace(
        "GITHUB_OUTPUT", ""
    )


def test_it_never_forces_tags_releases_or_touches_main(text: str) -> None:
    for forbidden in (
        "--force",
        " -f ",
        "+HEAD",
        "git tag",
        "gh release",
        "--follow-tags",
        "push --tags",
        "push origin main",
        "refs/heads/main",
        "--no-verify",
        "Co-authored-by",
        "--amend",
    ):
        assert forbidden not in text, forbidden
    assert "git push origin HEAD:refs/heads/develop" in text


def test_it_retries_a_refused_push_by_rebasing_three_times_at_most(text: str) -> None:
    assert "MAX_ATTEMPTS=3" in text
    assert "git rebase FETCH_HEAD" in text and "git rebase --abort" in text
    assert (
        text.count("tools/changelog.py verify") >= 3
    )  # prévisualisation, avant commit, après rebase


def test_only_the_changelog_is_staged_by_explicit_path(text: str) -> None:
    assert "git add CHANGELOG.md" in text
    assert "git add -A" not in text and "git add ." not in text and "commit -a" not in text
    assert "git diff --name-only" in text


def test_the_commit_takes_the_identity_of_the_head_commit_author(text: str) -> None:
    assert "%an" in text and "%ae" in text
    assert 'git config user.name "$AUTHOR_NAME"' in text
    assert 'git config user.email "$AUTHOR_EMAIL"' in text
    assert "tools/changelog.py commit-message" in text


def test_it_is_a_new_workflow_next_to_the_existing_ones() -> None:
    names = sorted(path.name for path in (ROOT / ".github" / "workflows").glob("*.yml"))

    assert names == ["changelog.yml", "ci.yml", "publish.yml", "release.yml", "tag.yml"]
