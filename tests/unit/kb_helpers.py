"""Fabrique d'entrées de base de remédiation pour les tests."""

import copy
from datetime import date
from pathlib import Path
from typing import Any

import yaml

TODAY = date(2026, 12, 5)


def cve_entry(**overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "kind": "cve",
        "id": "CVE-2026-0001",
        "title": "Vulnérabilité fictive",
        "severity": "high",
        "summary": "Résumé fictif.",
        "steps": ["Mettre à jour."],
        "references": ["https://example.com/advisory"],
        "last_reviewed": date(2026, 12, 1),
    }
    entry.update(overrides)
    return entry


def config_entry(**overrides: Any) -> dict[str, Any]:
    entry = cve_entry(kind="config", id="HDR-TEST-MISSING")
    entry.update(overrides)
    return entry


def component_entry(**overrides: Any) -> dict[str, Any]:
    entry = cve_entry(
        kind="component",
        id="nginx-lt-1-20-1",
        component="nginx",
        affected={"version_end_excluding": "1.20.1"},
        fixed_in="1.20.1",
        cves=["CVE-2026-0001"],
        backport_risk=True,
    )
    entry.update(overrides)
    return entry


def without(entry: dict[str, Any], *keys: str) -> dict[str, Any]:
    clone = copy.deepcopy(entry)
    for key in keys:
        del clone[key]
    return clone


def write_entry(root: Path, directory: str, entry: dict[str, Any], name: str | None = None) -> Path:
    folder = root / directory
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / (name or f"{str(entry['id']).lower()}.yaml")
    path.write_text(yaml.safe_dump(entry, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return path
