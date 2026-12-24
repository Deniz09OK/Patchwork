"""Analyse statique du workflow de release : manuel, develop seulement, droits minimaux."""

from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parent.parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
RELEASE = WORKFLOWS / "release.yml"


def load(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def triggers(data: dict[str, Any]) -> dict[str, Any]:
    # YAML 1.1 lit la clé « on » comme le booléen True.
    return data.get("on", data.get(True))


def steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    return job["steps"]


WORKFLOW = load(RELEASE)
JOBS = WORKFLOW["jobs"]


def test_the_only_trigger_is_a_manual_dispatch() -> None:
    on = triggers(WORKFLOW)

    assert set(on) == {"workflow_dispatch"}  # ni pull_request, ni pull_request_target, ni push
    text = RELEASE.read_text(encoding="utf-8")
    for forbidden in ("pull_request", "pull_request_target", "push:", "schedule", "workflow_run"):
        assert forbidden not in text.split("jobs:")[0], forbidden


def test_the_inputs_are_a_closed_choice_and_the_simulation_is_the_default() -> None:
    inputs = triggers(WORKFLOW)["workflow_dispatch"]["inputs"]

    assert inputs["bump"]["type"] == "choice" and inputs["bump"]["required"] is True
    assert inputs["bump"]["options"] == ["auto", "patch", "minor", "major"]  # auto en premier
    assert inputs["dry_run"]["type"] == "boolean" and inputs["dry_run"]["default"] is True


@pytest.mark.parametrize("job", sorted(JOBS))
def test_every_job_starts_by_refusing_any_ref_other_than_develop(job: str) -> None:
    first = steps(JOBS[job])[0]
    script = first["run"]

    assert first["name"] == "Refuse any run outside develop"
    assert 'if [ "$REF" != "refs/heads/develop" ]; then' in script and "exit 1" in script
    assert 'if [ "$EVENT" != "workflow_dispatch" ]; then' in script
    assert 'if [ "$REPOSITORY" != "$EXPECTED_REPOSITORY" ]; then' in script
    assert first["env"]["REF"] == "${{ github.ref }}"
    assert WORKFLOW["env"]["EXPECTED_REPOSITORY"] == "Deniz09OK/Patchwork"


@pytest.mark.parametrize("job", sorted(JOBS))
def test_every_checkout_targets_develop(job: str) -> None:
    checkouts = [item for item in steps(JOBS[job]) if "actions/checkout" in item.get("uses", "")]

    assert len(checkouts) == 1 and checkouts[0]["with"]["ref"] == "develop"


def test_permissions_are_minimal_and_write_access_is_limited_to_the_release_job() -> None:
    assert WORKFLOW["permissions"] == {"contents": "read"}
    # Le plan lit les PR existantes pour décider de la reprise : lecture seulement.
    assert JOBS["plan"]["permissions"] == {"contents": "read", "pull-requests": "read"}
    assert JOBS["open-release-pr"]["permissions"] == {
        "contents": "write",
        "pull-requests": "write",
    }
    assert JOBS["open-release-pr"]["needs"] == "plan"
    assert JOBS["open-release-pr"]["if"] == "${{ !inputs.dry_run }}"


def test_runs_cannot_overlap() -> None:
    assert WORKFLOW["concurrency"] == {"group": "release-pr", "cancel-in-progress": False}


def test_no_secret_is_used_only_the_ephemeral_repository_token() -> None:
    text = RELEASE.read_text(encoding="utf-8")

    assert "secrets." not in text
    assert "GITHUB_TOKEN" not in text.replace("GITHUB_STEP_SUMMARY", "").replace(
        "GITHUB_OUTPUT", ""
    )
    # Le jeton éphémère n'est transmis que par la variable GH_TOKEN, jamais écrit ailleurs.
    assert text.count("github.token") == text.count("GH_TOKEN: ${{ github.token }}")
    assert "workflow_call" not in text and "pull_request_target" not in text


def test_user_input_never_reaches_a_shell_script_directly() -> None:
    for job in JOBS.values():
        for step in steps(job):
            assert "${{ inputs." not in step.get("run", ""), step.get("name")
            assert "${{ github.event" not in step.get("run", ""), step.get("name")


def test_the_workflow_never_pushes_to_develop_or_main_and_never_tags_or_releases() -> None:
    text = RELEASE.read_text(encoding="utf-8")

    assert "push origin develop" not in text and "push origin main" not in text
    for forbidden in ("--force", " -f ", "git tag", "gh release", "push --tags", "--follow-tags"):
        assert forbidden not in text, forbidden
    assert 'git push origin "release/v$VERSION"' in text
    assert 'git switch -c "release/v$VERSION"' in text
    assert "--base develop" in text and "--base main" not in text


def test_it_checks_for_an_existing_release_and_that_only_the_expected_files_change() -> None:
    text = RELEASE.read_text(encoding="utf-8")

    assert text.count("tools/release.py decide") == 2  # au plan, puis juste avant d'agir
    assert "tools/release.py assess" in text  # la branche est contrôlée avant d'être poussée
    assert "tools/release.py check-lock" in text
    assert '"CHANGELOG.md pyproject.toml uv.lock "' in text
    assert "dry_run" in text and "uv lock" in text


def test_it_is_the_only_workflow_that_can_write_and_ci_stays_read_only() -> None:
    ci = load(WORKFLOWS / "ci.yml")

    assert ci["permissions"] == {"contents": "read"}
    assert sorted(path.name for path in WORKFLOWS.glob("*.yml")) == [
        "changelog.yml",
        "ci.yml",
        "publish.yml",
        "release.yml",
        "tag.yml",
    ]
    assert "release" not in (WORKFLOWS / "ci.yml").read_text(encoding="utf-8").lower()


def step(job: str, name: str) -> dict[str, Any]:
    """The step with exactly this name; a name that matches no step, or several, is an error."""
    [found] = [item for item in steps(JOBS[job]) if item["name"] == name]
    return found


CAPABILITY = "Check the ability of GitHub Actions to create a PR"
CAPABILITY_BEFORE_PUSH = f"{CAPABILITY} before pushing anything"
CREATE_BRANCH = "Create the release branch and apply the version"


def test_the_capability_check_comes_before_any_push_and_a_denial_stops_the_job() -> None:
    names = [item["name"] for item in steps(JOBS["open-release-pr"])]
    check = step("open-release-pr", CAPABILITY_BEFORE_PUSH)

    assert names.index(check["name"]) < names.index(step("open-release-pr", CREATE_BRANCH)["name"])
    assert "actions/permissions/workflow" in check["run"]
    assert "check-pr-capability" in check["run"] and 'exit "$code"' in check["run"]
    assert "git push" not in check["run"] and "gh pr create" not in check["run"]


def test_a_push_never_overwrites_and_only_happens_when_the_branch_does_not_exist() -> None:
    create = step("open-release-pr", CREATE_BRANCH)
    text = RELEASE.read_text(encoding="utf-8")

    assert create["if"] == "${{ steps.decide.outputs.action == 'create-branch-and-pr' }}"
    assert text.count("git push") == 1 and "--force" not in text and "+refs" not in text
    assert "git branch -D" not in text and "--delete" not in text and "push origin :" not in text
    assert create["run"].index("tools/release.py assess") < create["run"].index("git push")


def test_the_pull_request_is_opened_for_a_new_or_a_resumed_branch_but_not_twice() -> None:
    opening = step("open-release-pr", "Open the PR to develop")
    nothing = step("open-release-pr", "Nothing to do")

    assert opening["if"] == "${{ steps.decide.outputs.action != 'nothing-to-do' }}"
    assert nothing["if"] == "${{ steps.decide.outputs.action == 'nothing-to-do' }}"
    assert "git push" not in opening["run"] and "--base develop" in opening["run"]


def test_the_plan_reports_the_action_and_the_capability_even_in_a_simulation() -> None:
    assert JOBS["plan"]["outputs"]["action"] == "${{ steps.decide.outputs.action }}"
    assert "tools/release.py check-pr-capability" in step("plan", CAPABILITY)["run"]
    for job in JOBS.values():
        checkout = next(item for item in steps(job) if "actions/checkout" in item.get("uses", ""))
        assert checkout["with"]["fetch-depth"] == 0  # l'historique est nécessaire à la comparaison


def test_the_level_is_resolved_by_the_plan_and_exposed_to_the_creation_job() -> None:
    level = step("plan", "Resolve the level (auto is computed from the commits since the last tag)")
    compute = step("plan", "Compute the next version")
    names = [item["name"] for item in steps(JOBS["plan"])]

    assert level["id"] == "level" and level["env"]["BUMP"] == "${{ inputs.bump }}"
    assert "tools/release.py resolve-level" in level["run"] and '--bump "$BUMP"' in level["run"]
    assert "GITHUB_STEP_SUMMARY" in level["run"] and 'exit "$code"' in level["run"]
    assert JOBS["plan"]["outputs"]["level"] == "${{ steps.level.outputs.level }}"
    assert names.index(level["name"]) < names.index(compute["name"])
    # la version se calcule depuis le niveau résolu, jamais depuis la valeur brute « auto »
    assert compute["env"]["BUMP"] == "${{ steps.level.outputs.level }}"


def test_the_creation_job_recomputes_the_level_and_the_version_and_stops_on_any_difference() -> (
    None
):
    names = [item["name"] for item in steps(JOBS["open-release-pr"])]
    check = step(
        "open-release-pr",
        "Recompute the level and the version, identical to those of the plan (stop otherwise)",
    )
    capability = step("open-release-pr", CAPABILITY_BEFORE_PUSH)

    assert check["env"]["BUMP"] == "${{ inputs.bump }}"
    assert check["env"]["PLAN_LEVEL"] == "${{ needs.plan.outputs.level }}"
    assert check["env"]["PLAN_VERSION"] == "${{ needs.plan.outputs.version }}"
    assert '--expect-level "$PLAN_LEVEL"' in check["run"]
    assert '--expect-version "$PLAN_VERSION"' in check["run"]
    assert names.index(check["name"]) < names.index(capability["name"])
    assert "git push" not in check["run"]


def test_a_commit_title_never_reaches_a_script_or_a_workflow_command() -> None:
    text = RELEASE.read_text(encoding="utf-8")

    assert "git log" not in text  # l'historique est lu par tools/release.py, pas par le YAML
    assert text.count("tools/release.py resolve-level") == 2
