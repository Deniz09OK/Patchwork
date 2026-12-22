"""Chargement sûr des fichiers YAML de la base de remédiation."""

import importlib.resources
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError
from pydantic_core import ErrorDetails

from patchwork.remediation.schema import KIND_DIRECTORIES, KnowledgeDocument, KnowledgeEntry

MAX_FILE_BYTES = 64 * 1024

_MESSAGES = {
    "missing": "required field missing",
    "extra_forbidden": "unknown field",
    "string_type": "a string is expected",
    "bool_type": "a boolean (true or false) is expected",
    "list_type": "a list is expected",
    "dict_type": "an object is expected",
    "date_type": "a YYYY-MM-DD date is expected",
    "date_from_datetime_parsing": "invalid date, YYYY-MM-DD format expected",
    "date_parsing": "invalid date, YYYY-MM-DD format expected",
    "enum": "value not allowed",
    "literal_error": "value not allowed",
    "union_tag_invalid": "unknown entry type (kind)",
    "union_tag_not_found": 'required field "kind" missing',
    "string_pattern_mismatch": "invalid format",
    "string_too_long": "text too long",
    "string_too_short": "text too short",
    "too_long": "too many items",
    "too_short": "not enough items",
}


class KnowledgeFileError(Exception):
    """Fichier de la base illisible ou invalide (message destiné à l'utilisateur)."""

    def __init__(self, messages: list[str]) -> None:
        super().__init__("; ".join(messages))
        self.messages = messages


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader qui refuse les clés dupliquées et les ancres (donc aussi les alias).

    PyYAML garde silencieusement la dernière de deux clés identiques, et les alias (qui exigent
    une ancre) permettent des documents qui explosent en mémoire : ni l'un ni l'autre n'a sa
    place dans la base.
    """

    def compose_node(self, parent: Any, index: Any) -> Any:
        event = self.peek_event()  # type: ignore[no-untyped-call]
        if getattr(event, "anchor", None) is not None:
            raise yaml.constructor.ConstructorError(
                None,
                None,
                "YAML anchors are forbidden",
                event.start_mark,
            )
        return super().compose_node(parent, index)

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                if key in seen:
                    raise yaml.constructor.ConstructorError(
                        None, None, f"duplicate key: {key!r}", key_node.start_mark
                    )
                seen.add(key)
            except TypeError:
                continue  # clé non hashable : l'erreur est levée par PyYAML
        return super().construct_mapping(node, deep=deep)


def load_entry_file(path: Path) -> KnowledgeEntry:
    """Lit et valide un fichier ; lève KnowledgeFileError avec tous les problèmes trouvés."""
    if path.is_symlink():
        raise KnowledgeFileError(["symbolic links are forbidden"])
    try:
        size = path.stat().st_size
        if size > MAX_FILE_BYTES:
            raise KnowledgeFileError([f"file too large ({size} bytes, max {MAX_FILE_BYTES})"])
        raw = path.read_bytes()
    except OSError as error:
        raise KnowledgeFileError([f"cannot be read: {error.strerror or error}"]) from None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise KnowledgeFileError(["the file must be encoded in UTF-8"]) from None
    if text.startswith("﻿"):
        raise KnowledgeFileError(["the file must not start with a BOM"])
    try:
        data = yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - SafeLoader renforcé
    except yaml.YAMLError as error:
        raise KnowledgeFileError([f"invalid YAML: {_yaml_message(error)}"]) from None
    if not isinstance(data, dict):
        raise KnowledgeFileError(["the document must be a YAML object (keys and values)"])
    try:
        return KnowledgeDocument.model_validate(data).root
    except ValidationError as error:
        messages = sorted({_translate(detail) for detail in error.errors(include_url=False)})
        raise KnowledgeFileError(messages) from None


def default_knowledge_root() -> Path:
    """Dossier de la base : celle embarquée dans le paquet, sinon celle du dépôt source."""
    packaged = Path(str(importlib.resources.files("patchwork"))) / "knowledge"
    if packaged.is_dir():
        return packaged
    return Path(__file__).resolve().parents[3] / "knowledge"


def _yaml_message(error: yaml.YAMLError) -> str:
    mark = getattr(error, "problem_mark", None)
    problem = getattr(error, "problem", None) or str(error)
    if mark is not None:
        return f"{problem} (line {mark.line + 1}, column {mark.column + 1})"
    return str(problem)


def _translate(detail: ErrorDetails) -> str:
    path = detail["loc"]
    if path and path[0] in KIND_DIRECTORIES:
        path = path[1:]  # le type d'entrée (étiquette de l'union) n'aide pas à localiser l'erreur
    location = ".".join(str(part) for part in path)
    kind = detail["type"]
    if kind == "value_error":
        message = detail["msg"].removeprefix("Value error, ")
    else:
        message = _MESSAGES.get(kind, detail["msg"])
    return f"{location}: {message}" if location else message
