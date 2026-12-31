"""Analyse statique : les sondes actives sont isolées dans safety/ et absentes du scan passif."""

import ast
import importlib.util
from pathlib import Path

import pytest

import patchwork

ROOT = Path(patchwork.__file__).parent
PROBES = "patchwork.safety.probes"
FORBIDDEN_IO = {"os", "pathlib", "tempfile", "shutil", "sqlite3", "io", "glob", "pickle", "shelve"}


def modules_of(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
    return found


def file_of(module: str) -> Path | None:
    try:
        spec = importlib.util.find_spec(module)
    except ModuleNotFoundError:  # nom importé qui n'est pas un module (classe, fonction)
        return None
    return Path(spec.origin) if spec and spec.origin and spec.origin.endswith(".py") else None


def closure(start: str) -> set[str]:
    """Modules patchwork atteignables par import depuis ``start``."""
    seen: set[str] = set()
    pending = [start]
    while pending:
        module = pending.pop()
        if module in seen:
            continue
        path = file_of(module)
        if path is None:
            continue
        seen.add(module)
        pending.extend(name for name in modules_of(path) if name.startswith("patchwork"))
    return seen


def source_files() -> list[Path]:
    return sorted(ROOT.rglob("*.py"))


def test_only_the_safety_package_may_import_the_probe_client() -> None:
    importers = []
    for path in source_files():
        names = modules_of(path)
        if PROBES in names or any(name.endswith("ActiveProbeClient") for name in names):
            importers.append(path.relative_to(ROOT).as_posix())

    # Seul l'exécuteur de sondes (active.py) importe le client ; ni la CLI ni le rapport ne le font.
    assert importers == ["active.py"]


@pytest.mark.parametrize(
    "entry",
    ["patchwork.recon.crawler", "patchwork.recon.collector", "patchwork.fingerprint.engine"],
)
def test_the_passive_crawler_cannot_reach_the_probe_client(entry) -> None:
    reachable = closure(entry)

    assert PROBES not in reachable
    assert "patchwork.safety.verification" not in reachable


def test_the_probe_client_is_reached_only_through_the_active_runner() -> None:
    assert PROBES in closure("patchwork.active")
    assert "patchwork.safety.probes" not in modules_of(ROOT / "cli.py")
    assert "patchwork.active" in modules_of(ROOT / "cli.py")
    for entry in (
        "patchwork.report.build",
        "patchwork.report.view",
        "patchwork.exposure.interpret",
    ):
        assert PROBES not in closure(entry), entry


def test_the_probe_module_does_no_file_or_database_io() -> None:
    names = {name.split(".")[0] for name in modules_of(ROOT / "safety" / "probes.py")}

    assert names & FORBIDDEN_IO == set()


def test_the_probe_module_has_no_free_form_request_api() -> None:
    tree = ast.parse((ROOT / "safety" / "probes.py").read_text(encoding="utf-8"))
    client = next(
        node
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "ActiveProbeClient"
    )
    public = {
        node.name
        for node in client.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and not node.name.startswith("_")
    }

    assert public == {"probe", "aclose"}


def test_only_the_safety_package_opens_connections_to_the_target() -> None:
    allowed = {"safety", "cve", "cli.py"}  # cve : sources publiques ; cli : types d'erreurs httpx
    # The only modules of ai/ that can use httpx: none of them can reach the target. loopback.py is
    # limited to this computer, online.py to the chosen service (test_ai_online.py).
    ai_modules = {
        "ai/exchange.py",
        "ai/loopback.py",
        "ai/ollama.py",
        "ai/online.py",
        "ai/openai_format.py",
    }
    offenders = []
    for path in source_files():
        relative = path.relative_to(ROOT)
        top = relative.parts[0]
        if top in allowed or relative.name in allowed or relative.name == "__init__.py":
            continue
        if relative.as_posix() in ai_modules:
            continue
        names = modules_of(path)
        if names & {"socket", "ssl", "urllib.request", "http.client", "requests", "aiohttp"}:
            offenders.append(relative.as_posix())
        if "httpx" in names and top != "recon":
            offenders.append(relative.as_posix())

    assert offenders == []


def test_the_closure_helper_actually_sees_imports() -> None:
    assert PROBES in closure(PROBES)
    assert "patchwork.safety.verification" in closure("patchwork.cli")
    assert "patchwork.safety.client" in closure("patchwork.recon.crawler")


THIRD_PARTY_NETWORK = {
    "httpx", "socket", "ssl", "asyncio", "urllib", "http.client", "requests", "aiohttp",
    "subprocess", "selectors", "ftplib", "smtplib",
}  # fmt: skip


def test_the_interpretation_module_cannot_make_a_request() -> None:
    reachable = closure("patchwork.exposure.interpret")

    assert "patchwork.exposure.interpret" in reachable
    assert {"patchwork.safety.client", "patchwork.safety.transport", PROBES} & reachable == set()
    assert {"patchwork.safety.verification", "patchwork.safety.policy"} & reachable == set()
    for module in reachable:
        path = file_of(module)
        assert path is not None
        names = {name.split(".")[0] for name in modules_of(path)} | modules_of(path)
        assert names & THIRD_PARTY_NETWORK == set(), module
        assert "logging" not in names, module  # aucune trace possible du contenu reçu


def test_the_exposure_package_only_imports_the_network_free_catalogue() -> None:
    for path in sorted((ROOT / "exposure").glob("*.py")):
        safety = {name for name in modules_of(path) if name.startswith("patchwork.safety")}
        assert all(name.startswith("patchwork.safety.catalog") for name in safety), path.name
