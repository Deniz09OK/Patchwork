"""Export JSON du rapport, schémas JSON publiés et choix du modèle selon ``schema_version``.

Sortie déterministe : clés triées, indentation de 2 espaces, UTF-8 sans BOM, une seule fin de ligne
(LF, jamais CRLF, y compris sous Windows). The control characters of each text are removed, as in
the two other formats.

Un lecteur choisit le schéma d'après ``schema_version`` (``schemas/report-v<N>.schema.json``) et
refuse toute version inconnue : ``load_report`` le fait pour les versions 1 à 5.
"""

import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from patchwork.report import model, model_v1, model_v2, model_v3, model_v4
from patchwork.report.sanitize import remove_controls
from patchwork.safety.catalog import MAX_PROBE_REQUESTS

SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"
SCHEMA_DIRECTORY = Path(__file__).parent / "schemas"
CURRENT_VERSION = 5
# Modèle de lecture de chaque version publiée ; toute autre valeur est refusée.
MODELS: dict[int, type[BaseModel]] = {
    1: model_v1.Report,
    2: model_v2.Report,
    3: model_v3.Report,
    4: model_v4.Report,
    5: model.Report,
}


class UnsupportedSchemaVersionError(ValueError):
    """``schema_version`` absent, invalide ou inconnu : le rapport n'est pas lu."""


def _clean(value: Any) -> Any:
    """The same document, where each text went through ``remove_controls``."""
    if isinstance(value, str):
        return remove_controls(value, keep_newlines=True)
    if isinstance(value, list):
        return [_clean(item) for item in value]
    if isinstance(value, dict):
        return {key: _clean(item) for key, item in value.items()}
    return value


def render_json(report: BaseModel) -> str:
    data = _clean(report.model_dump(mode="json"))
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
            f"Unsupported report version (known versions: {supported})."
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
    reasons = model_v2.REASONS_BY_OUTCOME
    no_response = sorted(model_v2.NO_RESPONSE_REASONS)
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


_ADAPTATION_NULLS = {
    "text": _NULL,
    "from_cache": _NULL,
    "fallback_reason": _NULL,
    "warning": _NULL,
}


def _adaptation_rules(fallback_warnings: dict[str, str]) -> list[dict[str, Any]]:
    fixed_warnings = [
        _when("fallback_reason", reason, then={"properties": {"warning": {"const": warning}}})
        for reason, warning in fallback_warnings.items()
    ]
    return [
        _when("status", "not_requested", "not_eligible", then={"properties": _ADAPTATION_NULLS}),
        _when(
            "status",
            "adapted",
            then={
                "properties": {
                    "text": _OBJECT,
                    "from_cache": {"type": "boolean"},
                    "fallback_reason": _NULL,
                    "warning": _NULL,
                }
            },
        ),
        _when(
            "status",
            "fallback",
            then={
                "properties": {
                    "text": _NULL,
                    "from_cache": _NULL,
                    "fallback_reason": _TEXT,
                    "warning": _TEXT,
                },
                "allOf": fixed_warnings,
            },
        ),
    ]


def _remediation_rules() -> list[dict[str, Any]]:
    """Source et état d'adaptation d'accord avec la nature de la remédiation."""

    def adaptation(*values: str) -> dict[str, Any]:
        state = {"properties": _equals("status", *values), "required": ["status"]}
        return {"properties": {"adaptation": state}, "required": ["adaptation"]}

    eligible = {
        "properties": {**_equals("status", "available"), **_equals("match", "cve", "component")},
        "required": ["status", "match"],
    }
    return [
        {"if": adaptation("adapted"), "then": {"properties": _equals("source", "kb+ai")}},
        {"if": {"not": adaptation("adapted")}, "then": {"properties": _equals("source", "kb")}},
        {"if": adaptation("adapted", "fallback"), "then": eligible},
        {"if": adaptation("not_eligible"), "then": {"not": eligible}},
    ]


def _ai_rules() -> list[dict[str, Any]]:
    counts = {"eligible": _INTEGER, "adapted": _INTEGER, "fallback": _INTEGER}
    return [
        _when(
            "status",
            "not_requested",
            then={
                "properties": {
                    "provider": _NULL,
                    "model": _NULL,
                    "eligible": _NULL,
                    "adapted": _NULL,
                    "fallback": _NULL,
                    "warnings": {"maxItems": 0},
                }
            },
        ),
        _when(
            "status",
            "completed",
            then={
                "properties": {**counts, "provider": _TEXT, "fallback": {"const": 0}},
                "required": ["provider"],
            },
        ),
        _when(
            "status",
            "partial",
            then={
                "properties": {**counts, "provider": _TEXT, "fallback": {"minimum": 1}},
                "required": ["provider"],
            },
        ),
    ]


def _protocol_schema(report: type[BaseModel], version: int) -> dict[str, Any]:
    """Schéma des versions 2 et suivantes, avec les règles conditionnelles du mode et des sondes."""
    schema = report.model_json_schema()
    schema["$schema"] = SCHEMA_DIALECT
    # Versions 2 and 3 are frozen with their French title; later versions are in English.
    title = "Rapport Patchwork" if version <= 3 else "Patchwork report"
    schema["title"] = f"{title} (schema_version {version})"
    definitions = schema["$defs"]
    definitions["OwnershipInfo"]["allOf"] = _ownership_rules()
    definitions["ProbesInfo"]["allOf"] = _probes_rules()
    definitions["ProbeInfo"]["allOf"] = _probe_rules()
    schema["allOf"] = [
        _mode_rule("passive", ("not_requested",), ("not_requested",)),
        _mode_rule("active-safe", ("verified", "loopback_exempt"), ("completed", "partial")),
    ]
    return schema


def _schema_with_ai(
    report: type[BaseModel], version: int, fallback_warnings: dict[str, str]
) -> dict[str, Any]:
    """Schéma des versions 3 et suivantes : le bloc ``ai`` et l'adaptation de chaque remédiation."""
    schema = _protocol_schema(report, version)
    definitions = schema["$defs"]
    definitions["AdaptationInfo"]["allOf"] = _adaptation_rules(fallback_warnings)
    definitions["RemediationInfo"]["allOf"] = _remediation_rules()
    definitions["AiInfo"]["allOf"] = _ai_rules()
    # Seuls les textes fixes de repli, sans doublon : rien d'autre ne peut y figurer.
    warnings = definitions["AiInfo"]["properties"]["warnings"]
    warnings["items"] = {"enum": list(fallback_warnings.values())}
    warnings["uniqueItems"] = True
    return schema


def json_schema(version: int = CURRENT_VERSION) -> dict[str, Any]:
    if version == 1:
        schema = model_v1.Report.model_json_schema()
        schema["$schema"] = SCHEMA_DIALECT
        schema["title"] = "Rapport Patchwork (schema_version 1)"
        return schema
    if version == 2:
        return _protocol_schema(model_v2.Report, 2)
    if version == 3:
        return _schema_with_ai(model_v3.Report, 3, model_v3.FALLBACK_WARNINGS)
    if version == 4:
        return _schema_with_ai(model_v4.Report, 4, model_v4.FALLBACK_WARNINGS)
    return _schema_with_ai(model.Report, 5, model.FALLBACK_WARNINGS)


def render_schema(version: int = CURRENT_VERSION) -> str:
    return json.dumps(json_schema(version), sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def schema_path(version: int = CURRENT_VERSION) -> Path:
    return SCHEMA_DIRECTORY / f"report-v{version}.schema.json"


def main(arguments: Sequence[str] = ()) -> int:
    """Affiche le schéma publié (version 5 par défaut ; ``1`` à ``4`` pour un ancien)."""
    version = int(arguments[0]) if arguments else CURRENT_VERSION
    sys.stdout.buffer.write(render_schema(version).encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
