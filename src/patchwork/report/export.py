"""Export JSON du rapport et schéma JSON publié.

Sortie déterministe : clés triées, indentation de 2 espaces, UTF-8 sans BOM, une seule fin de ligne
(LF, jamais CRLF, y compris sous Windows).
"""

import json
import sys
from pathlib import Path
from typing import Any

from patchwork.report.model import Report

SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"
SCHEMA_DIRECTORY = Path(__file__).parent / "schemas"


def render_json(report: Report) -> str:
    data = report.model_dump(mode="json")
    return json.dumps(data, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def write_json(report: Report, path: Path) -> None:
    """Écrit le rapport en octets, sans conversion de fin de ligne."""
    path.write_bytes(render_json(report).encode("utf-8"))


def json_schema() -> dict[str, Any]:
    schema = Report.model_json_schema()
    schema["$schema"] = SCHEMA_DIALECT
    schema["title"] = "Rapport Patchwork (schema_version 1)"
    return schema


def render_schema() -> str:
    return json.dumps(json_schema(), sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def schema_path(version: int = 1) -> Path:
    return SCHEMA_DIRECTORY / f"report-v{version}.schema.json"


def main() -> int:
    """Affiche le schéma publié ; voir schema_path() pour le fichier à régénérer."""
    sys.stdout.buffer.write(render_schema().encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
