"""Analyse statique de la CI : actions épinglées par SHA, Dependabot configuré."""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parent.parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
DEPENDABOT = ROOT / ".github" / "dependabot.yml"

# « owner/repo[/chemin]@<sha40> # <version> », la forme que Dependabot sait mettre à jour.
PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40} # v?\d+(\.\d+)*\S*$")
USES_LINE = re.compile(r"^\s*(?:-\s+)?uses:\s*(?P<value>.+?)\s*$")


def workflow_files() -> list[Path]:
    files = sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")])
    assert files, "aucun workflow trouvé"
    return files


def uses_entries() -> list[tuple[str, int, str]]:
    entries = []
    for path in workflow_files():
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            match = USES_LINE.match(line)
            if match:
                entries.append((path.name, number, match["value"]))
    return entries


def test_workflows_use_at_least_one_action() -> None:
    assert uses_entries()


@pytest.mark.parametrize(("name", "number", "value"), uses_entries())
def test_every_action_is_pinned_by_sha_with_a_version_comment(
    name: str, number: int, value: str
) -> None:
    if value.startswith("./"):  # action locale du dépôt : rien à épingler
        return
    assert PINNED.match(value), (
        f"{name}:{number} : « {value} » n'est pas « action@<sha40> # <version> »"
    )


def test_pinned_comment_gives_an_exact_version() -> None:
    for name, number, value in uses_entries():
        if value.startswith("./"):
            continue
        version = value.split("# ", 1)[1]
        assert re.fullmatch(r"v?\d+\.\d+\.\d+\S*", version), (
            f"{name}:{number} : version inexacte « {version} »"
        )


def dependabot() -> dict[str, Any]:
    data = yaml.safe_load(DEPENDABOT.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_dependabot_is_version_2() -> None:
    assert dependabot()["version"] == 2


@pytest.mark.parametrize("ecosystem", ["github-actions", "uv"])
def test_dependabot_covers_the_ecosystem_on_develop(ecosystem: str) -> None:
    matching = [u for u in dependabot()["updates"] if u["package-ecosystem"] == ecosystem]
    assert len(matching) == 1
    update = matching[0]
    assert update["directory"] == "/"
    assert update["target-branch"] == "develop"
    assert update["schedule"]["interval"] == "weekly"
    assert update["commit-message"] == {"prefix": "build", "include": "scope"}
    assert update["open-pull-requests-limit"] == 5
    grouped = [g["update-types"] for g in update["groups"].values()]
    assert any({"minor", "patch"} <= set(types) for types in grouped)


def test_dependabot_declares_only_the_two_ecosystems() -> None:
    assert {u["package-ecosystem"] for u in dependabot()["updates"]} == {"github-actions", "uv"}
