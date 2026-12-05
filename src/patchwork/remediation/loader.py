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
    "missing": "champ obligatoire manquant",
    "extra_forbidden": "champ inconnu",
    "string_type": "une chaîne de caractères est attendue",
    "bool_type": "un booléen (true ou false) est attendu",
    "list_type": "une liste est attendue",
    "dict_type": "un objet est attendu",
    "date_type": "une date AAAA-MM-JJ est attendue",
    "date_from_datetime_parsing": "date invalide, format AAAA-MM-JJ attendu",
    "date_parsing": "date invalide, format AAAA-MM-JJ attendu",
    "enum": "valeur non autorisée",
    "literal_error": "valeur non autorisée",
    "union_tag_invalid": "type d'entrée (kind) inconnu",
    "union_tag_not_found": "champ « kind » obligatoire manquant",
    "string_pattern_mismatch": "format invalide",
    "string_too_long": "texte trop long",
    "string_too_short": "texte trop court",
    "too_long": "trop d'éléments",
    "too_short": "pas assez d'éléments",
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
                "les ancres YAML sont interdites",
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
                        None, None, f"clé dupliquée : {key!r}", key_node.start_mark
                    )
                seen.add(key)
            except TypeError:
                continue  # clé non hashable : l'erreur est levée par PyYAML
        return super().construct_mapping(node, deep=deep)


def load_entry_file(path: Path) -> KnowledgeEntry:
    """Lit et valide un fichier ; lève KnowledgeFileError avec tous les problèmes trouvés."""
    if path.is_symlink():
        raise KnowledgeFileError(["les liens symboliques sont interdits"])
    try:
        size = path.stat().st_size
        if size > MAX_FILE_BYTES:
            raise KnowledgeFileError(
                [f"fichier trop volumineux ({size} octets, max {MAX_FILE_BYTES})"]
            )
        raw = path.read_bytes()
    except OSError as error:
        raise KnowledgeFileError([f"lecture impossible : {error.strerror or error}"]) from None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise KnowledgeFileError(["le fichier doit être encodé en UTF-8"]) from None
    if text.startswith("﻿"):
        raise KnowledgeFileError(["le fichier ne doit pas commencer par un BOM"])
    try:
        data = yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - SafeLoader renforcé
    except yaml.YAMLError as error:
        raise KnowledgeFileError([f"YAML invalide : {_yaml_message(error)}"]) from None
    if not isinstance(data, dict):
        raise KnowledgeFileError(["le document doit être un objet YAML (clés et valeurs)"])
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
        return f"{problem} (ligne {mark.line + 1}, colonne {mark.column + 1})"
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
    return f"{location} : {message}" if location else message
