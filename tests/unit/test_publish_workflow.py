"""Analyse statique du workflow de publication PyPI : droits minimaux, aucun secret, pas de tag."""

import re
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).parent.parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
PUBLISH = WORKFLOWS / "publish.yml"
TEXT = PUBLISH.read_text(encoding="utf-8")
WORKFLOW: dict[str, Any] = yaml.safe_load(TEXT)
JOBS: dict[str, Any] = WORKFLOW["jobs"]
# YAML 1.1 lit la clé « on » comme le booléen True.
ON: dict[str, Any] = WORKFLOW.get("on", WORKFLOW.get(True))


def steps(job: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = JOBS[job]["steps"]
    return found


def step(job: str, name_part: str) -> dict[str, Any]:
    return next(item for item in steps(job) if name_part in item["name"])


def test_it_builds_on_pull_requests_and_pushes_and_publishes_only_on_a_release() -> None:
    assert set(ON) == {"pull_request", "push", "release"}
    assert ON["pull_request"] == {"branches": ["develop", "main"]}
    assert ON["push"] == {"branches": ["develop", "main"]}  # jamais de « tags »
    assert ON["release"] == {"types": ["published"]}
    # ni tag, ni pull_request_target, ni lancement manuel, ni planification : l'ensemble des
    # déclencheurs est fermé ci-dessus.


def test_the_default_permissions_are_read_only_and_the_build_job_adds_none() -> None:
    assert WORKFLOW["permissions"] == {"contents": "read"}
    assert "permissions" not in JOBS["build"]
    assert JOBS["build"].get("environment") is None
    assert JOBS["build"].get("if") is None  # la construction tourne aussi sur les PR


def test_only_the_publish_job_gets_a_write_permission_and_it_is_the_oidc_token() -> None:
    assert JOBS["publish"]["permissions"] == {"id-token": "write"}  # et rien d'autre
    assert yaml.safe_dump(WORKFLOW).count("write") == 1  # le commentaire d'en-tête est exclu


def test_the_publish_job_needs_the_build_the_pypi_environment_and_a_release() -> None:
    publish = JOBS["publish"]

    assert publish["needs"] == "build"
    assert publish["environment"]["name"] == "pypi"
    assert publish["environment"]["url"] == "https://pypi.org/p/patchwork-scan"
    assert "github.event_name == 'release'" in publish["if"]
    assert "github.repository == 'Deniz09OK/Patchwork'" in publish["if"]


def test_the_publish_job_only_downloads_the_built_files_and_publishes_them() -> None:
    published = steps("publish")

    assert [item["uses"].split("@")[0] for item in published] == [
        "actions/download-artifact",
        "pypa/gh-action-pypi-publish",
    ]  # pas de checkout, aucun code du dépôt n'est exécuté avec le jeton OIDC
    assert published[0]["with"] == {"name": "dist", "path": "dist/"}
    assert "with" not in published[1]  # ni mot de passe, ni jeton, ni dépôt alternatif
    assert not any("run" in item for item in published)


def test_there_is_no_secret_token_or_password_anywhere() -> None:
    lowered = TEXT.lower()

    assert "secrets." not in lowered
    for word in ("password", "pypi_token", "twine_", "api_token", "repository-url", "username"):
        assert word not in lowered, word


def test_every_action_is_pinned_by_sha_with_the_exact_version_in_a_comment() -> None:
    uses = re.findall(r"uses:\s*(\S+)\s*# (v\d+\.\d+\.\d+)", TEXT)

    assert sorted(item[0].split("@")[0] for item in uses) == [
        "actions/checkout",
        "actions/download-artifact",
        "actions/upload-artifact",
        "astral-sh/setup-uv",
        "pypa/gh-action-pypi-publish",
    ]
    for reference, _ in uses:
        assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", reference), reference
    assert TEXT.count("uses:") == len(uses)


def test_the_build_runs_uv_build_then_twine_strict_with_an_exact_version_then_the_checker() -> None:
    names = [item["name"] for item in steps("build")]
    build = step("build", "Build the sdist")
    twine = step("build", "Check the metadata")
    checker = step("build", "Check the distributions")

    assert build["run"] == "uv build"
    assert re.fullmatch(
        r"uvx --from twine==\d+\.\d+\.\d+ twine check --strict dist/\*", twine["run"]
    )
    assert checker["run"] == "uv run --no-project python tools/check_dist.py --dist dist"
    assert names.index(build["name"]) < names.index(twine["name"]) < names.index(checker["name"])
    assert names[-1] == "Upload the distributions"


def test_the_tag_must_be_v_plus_the_version_and_a_pre_release_or_a_foreign_commit_is_refused() -> (
    None
):
    tag = step("build", "release tag")
    guard = step("build", "pre-release")
    names = [item["name"] for item in steps("build")]

    assert tag["if"] == guard["if"] == "github.event_name == 'release'"
    assert tag["env"] == {"RELEASE_TAG": "${{ github.event.release.tag_name }}"}
    assert tag["run"].endswith('--tag "$RELEASE_TAG"')
    assert guard["env"] == {"PRERELEASE": "${{ github.event.release.prerelease }}"}
    assert 'git merge-base --is-ancestor "$GITHUB_SHA" origin/main' in guard["run"]
    assert names.index(guard["name"]) < names.index("Build the sdist and the wheel")


def test_the_event_values_never_enter_a_script_directly() -> None:
    for job in JOBS:
        for item in steps(job):
            assert "${{" not in item.get("run", ""), item["name"]


def test_the_checkout_keeps_no_credentials_and_sees_main_for_the_release_check() -> None:
    checkout = step("build", "Check out")

    assert checkout["with"] == {"fetch-depth": 0, "persist-credentials": False}


def test_the_build_does_not_use_a_cache_and_keeps_the_artifact_for_the_publish_job() -> None:
    setup = step("build", "Install uv")
    upload = step("build", "Upload")

    assert setup["with"]["enable-cache"] is False and setup["with"]["python-version"] == "3.12"
    assert upload["with"]["name"] == "dist" and upload["with"]["path"] == "dist/"
    assert upload["with"]["if-no-files-found"] == "error"


def test_it_is_the_only_workflow_with_the_oidc_permission_and_the_pypi_environment() -> None:
    for path in WORKFLOWS.glob("*.yml"):
        if path != PUBLISH:
            text = path.read_text(encoding="utf-8")
            assert "id-token" not in text and "environment:" not in text, path.name
            assert "pypi" not in text.lower(), path.name
