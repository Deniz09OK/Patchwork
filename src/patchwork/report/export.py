"""Export JSON du rapport, schémas JSON publiés et choix du modèle selon ``schema_version``.

Sortie déterministe : clés triées, indentation de 2 espaces, UTF-8 sans BOM, une seule fin de ligne
(LF, jamais CRLF, y compris sous Windows).

Un lecteur choisit le schéma d'après ``schema_version`` (``schemas/report-v<N>.schema.json``) et
refuse toute version inconnue : ``load_report`` le fait pour les versions 1 et 2.
"""

import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from patchwork.report import model, model_v1
from patchwork.safety.catalog import MAX_PROBE_REQUESTS

SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"
SCHEMA_DIRECTORY = Path(__file__).parent / "schemas"
CURRENT_VERSION = 2
# Modèle de lecture de chaque version publiée ; toute autre valeur est refusée.
MODELS: dict[int, type[BaseModel]] = {1: model_v1.Report, 2: model.Report}


class UnsupportedSchemaVersionError(ValueError):
    """``schema_version`` absent, invalide ou inconnu : le rapport n'est pas lu."""


def render_json(report: BaseModel) -> str:
    data = report.model_dump(mode="json")
    return json.dumps(data, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def write_json(report: BaseModel, path: Path) -> None:
    """Écrit le rapport en octets, sans conversion de fin de ligne."""
    path.write_bytes(render_json(report).encode("utf-8"))


def load_report(data: Any) -> BaseModel:
    """Lit un rapport de version publiée ; refuse une version absente, invalide ou inconnue."""
    version = data.get("schema_version") if isinstance(data, dict) else None
    if type(version) is not int or version not in MODELS:  # bool exclu : True == 1
        supported = ", ".join(str(item) for item in sorted(MODELS))
        raise UnsupportedSchemaVersionError(
            f"Version de rapport non prise en charge (versions connues : {supported})."
        )
    return MODELS[version].model_validate(data)


def _equals(name: str, *values: str) -> dict[str, Any]:
    return {name: {"const": values[0]} if len(values) == 1 else {"enum": list(values)}}


def _when(field: str, *values: str, then: dict[str, Any]) -> dict[str, Any]:
    condition = {"properties": _equals(field, *values), "required": [field]}
    return {"if": condition, "then": then}


_NULL = {"type": "null"}
_TEXT = {"type": "string"}
_OBJECT = {"type": "object"}
_INTEGER = {"type": "integer"}


def _ownership_rules() -> list[dict[str, Any]]:
    nulls = {
        key: _NULL
        for key in ("method", "origin", "verified_at", "expires_at", "challenge_fingerprint")
    }
    present = {"origin": _TEXT, "verified_at": _TEXT, "expires_at": _TEXT}
    return [
        _when("status", "not_requested", then={"properties": nulls}),
        _when(
            "status",
            "verified",
            then={
                "properties": {
                    **present,
                    "method": {"enum": ["well-known", "meta"]},
                    "challenge_fingerprint": _TEXT,
                }
            },
        ),
        _when(
            "status",
            "loopback_exempt",
            then={
                "properties": {
                    **present,
                    "method": {"const": "loopback"},
                    "challenge_fingerprint": _NULL,
                }
            },
        ),
    ]


def _probes_rules() -> list[dict[str, Any]]:
    return [
        _when(
            "status",
            "not_requested",
            then={
                "properties": {"max_requests": _NULL, "results": {"maxItems": 0}},
            },
        ),
        _when(
            "status",
            "completed",
            "partial",
            then={
                "properties": {
                    "max_requests": {"const": MAX_PROBE_REQUESTS},
                    "results": {"minItems": 3, "maxItems": 3},
                }
            },
        ),
    ]


def _probe_rules() -> list[dict[str, Any]]:
    reasons = model.REASONS_BY_OUTCOME
    no_response = sorted(model.NO_RESPONSE_REASONS)
    available = {
        "properties": {
            "remediation": {
                "type": "object",
                "properties": {"status": {"const": "available"}},
                "required": ["status"],
            }
        },
        "required": ["remediation"],
    }
    empty = {"signature": _NULL, "remediation": _NULL, "editorial_severity": _NULL}
    return [
        _when(
            "outcome",
            "exposed",
            then={
                "properties": {
                    "signature": _TEXT,
                    "reason": {"const": "signature_observed"},
                    "confidence": {"const": "confirmed"},
                    "status_code": {"type": "integer"},
                    "remediation": {"type": "object"},
                },
                "allOf": [
                    {
                        "if": available,
                        "then": {"properties": {"editorial_severity": {"type": "object"}}},
                    },
                    {
                        "if": {"not": available},
                        "then": {"properties": {"editorial_severity": _NULL}},
                    },
                ],
            },
        ),
        _when(
            "outcome",
            "not_exposed",
            then={
                "properties": {
                    **empty,
                    "reason": {"enum": sorted(reasons["not_exposed"])},
                    "confidence": {"enum": ["probable", "possible"]},
                    "status_code": {"type": "integer"},
                }
            },
        ),
        _when(
            "outcome",
            "inconclusive",
            then={
                "properties": {
                    **empty,
                    "reason": {"enum": sorted(reasons["inconclusive"])},
                    "confidence": _NULL,
                    "status_code": {"type": "integer"},
                }
            },
        ),
        _when(
            "outcome",
            "error",
            then={
                "properties": {
                    **empty,
                    "reason": {"enum": sorted(reasons["error"])},
                    "confidence": _NULL,
                },
                "allOf": [
                    _when("reason", *no_response, then={"properties": {"status_code": _NULL}}),
                    {
                        "if": {
                            "properties": {"reason": {"const": "server_error"}},
                            "required": ["reason"],
                        },
                        "then": {"properties": {"status_code": {"type": "integer"}}},
                    },
                ],
            },
        ),
    ]


def _mode_rule(mode: str, ownership: tuple[str, ...], probes: tuple[str, ...]) -> dict[str, Any]:
    scan = {"properties": _equals("mode", mode), "required": ["mode"]}
    return {
        "if": {"properties": {"scan": scan}, "required": ["scan"]},
        "then": {
            "properties": {
                "ownership": {"properties": _equals("status", *ownership)},
                "probes": {"properties": _equals("status", *probes)},
            }
        },
    }


def json_schema(version: int = CURRENT_VERSION) -> dict[str, Any]:
    if version == 1:
        schema = model_v1.Report.model_json_schema()
        schema["$schema"] = SCHEMA_DIALECT
        schema["title"] = "Rapport Patchwork (schema_version 1)"
        return schema
    schema = model.Report.model_json_schema()
    schema["$schema"] = SCHEMA_DIALECT
    schema["title"] = "Rapport Patchwork (schema_version 2)"
    definitions = schema["$defs"]
    definitions["OwnershipInfo"]["allOf"] = _ownership_rules()
    definitions["ProbesInfo"]["allOf"] = _probes_rules()
    definitions["ProbeInfo"]["allOf"] = _probe_rules()
    schema["allOf"] = [
        _mode_rule("passive", ("not_requested",), ("not_requested",)),
        _mode_rule("active-safe", ("verified", "loopback_exempt"), ("completed", "partial")),
    ]
    return schema


def render_schema(version: int = CURRENT_VERSION) -> str:
    return json.dumps(json_schema(version), sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def schema_path(version: int = CURRENT_VERSION) -> Path:
    return SCHEMA_DIRECTORY / f"report-v{version}.schema.json"


def main(arguments: Sequence[str] = ()) -> int:
    """Affiche le schéma publié (version 2 par défaut ; ``1`` pour l'ancien) sur la sortie."""
    version = int(arguments[0]) if arguments else CURRENT_VERSION
    sys.stdout.buffer.write(render_schema(version).encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
