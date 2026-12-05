"""Schéma de la base de remédiation (données YAML, relues via des PR).

La base est de la donnée, pas du code : chaque fichier décrit une entrée validée par ce schéma.
Les identifiants et les clés sont en anglais ; le texte destiné à l'utilisateur est en français.
"""

import re
import unicodedata
from datetime import date
from typing import Annotated, Literal, Self
from urllib.parse import urlsplit

from packaging.version import InvalidVersion, Version
from pydantic import BaseModel, ConfigDict, Field, RootModel, field_validator, model_validator

from patchwork.models import Severity

MAX_TITLE_LENGTH = 200
MAX_SUMMARY_LENGTH = 2_000
MAX_STEP_LENGTH = 500
MAX_STEPS = 20
MAX_SNIPPETS = 10
MAX_SNIPPET_LENGTH = 4_000
MAX_REFERENCES = 10

_CVE_ID = r"^CVE-\d{4}-\d{4,}$"
_CONFIG_ID = r"^[A-Z]{2,6}(?:-[A-Z0-9]+)+$"
_SLUG = r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$"
_ALLOWED_CONTROL_CHARACTERS = frozenset("\n\t")


def _check_text(value: str, *, multiline: bool) -> str:
    """Refuse les caractères de contrôle, qui n'ont rien à faire dans un texte de rapport."""
    if not value.strip():
        raise ValueError("le texte ne doit pas être vide")
    allowed = _ALLOWED_CONTROL_CHARACTERS if multiline else frozenset()
    for character in value:
        if unicodedata.category(character).startswith("C") and character not in allowed:
            raise ValueError(f"caractère de contrôle interdit (U+{ord(character):04X})")
    return value


def _check_version(value: str) -> str:
    try:
        Version(value)
    except InvalidVersion:
        raise ValueError(f"version invalide : {value!r}") from None
    return value


def _check_https_url(value: str) -> str:
    if re.search(r"\s", value):
        raise ValueError("l'URL ne doit pas contenir d'espace")
    parts = urlsplit(value)
    if parts.scheme != "https":
        raise ValueError("seules les URL https:// sont autorisées")
    if not parts.hostname:
        raise ValueError("l'URL doit contenir un nom d'hôte")
    if parts.username is not None or parts.password is not None:
        raise ValueError("l'URL ne doit pas contenir d'identifiants")
    return value


Title = Annotated[str, Field(max_length=MAX_TITLE_LENGTH)]
HttpsUrl = Annotated[str, Field(max_length=2_000)]


class _Model(BaseModel):
    # Toute clé inconnue est une erreur : une faute de frappe ne doit pas passer inaperçue.
    model_config = ConfigDict(extra="forbid", frozen=True)


class Snippet(_Model):
    platform: Annotated[str, Field(pattern=_SLUG, max_length=40)]
    code: Annotated[str, Field(max_length=MAX_SNIPPET_LENGTH)]

    @field_validator("code")
    @classmethod
    def _code_is_text(cls, value: str) -> str:
        return _check_text(value, multiline=True)


class VersionRange(_Model):
    """Plage de versions affectées, avec les mêmes bornes que les plages NVD."""

    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None

    @field_validator(
        "version_start_including",
        "version_start_excluding",
        "version_end_including",
        "version_end_excluding",
    )
    @classmethod
    def _bound_is_a_version(cls, value: str | None) -> str | None:
        return None if value is None else _check_version(value)

    @model_validator(mode="after")
    def _range_is_consistent(self) -> Self:
        starts = [self.version_start_including, self.version_start_excluding]
        ends = [self.version_end_including, self.version_end_excluding]
        if not any(starts) and not any(ends):
            raise ValueError("la plage doit avoir au moins une borne")
        if all(starts) or all(ends):
            raise ValueError("une plage ne peut avoir qu'une borne de début et une borne de fin")
        start = next((value for value in starts if value), None)
        end = next((value for value in ends if value), None)
        if start is not None and end is not None and Version(start) > Version(end):
            raise ValueError("la borne de début est postérieure à la borne de fin")
        return self

    def contains(self, version: str) -> bool:
        candidate = Version(version)
        if self.version_start_including and candidate < Version(self.version_start_including):
            return False
        if self.version_start_excluding and candidate <= Version(self.version_start_excluding):
            return False
        if self.version_end_including and candidate > Version(self.version_end_including):
            return False
        return not (self.version_end_excluding and candidate >= Version(self.version_end_excluding))


class FixedVersion(_Model):
    component: Annotated[str, Field(pattern=_SLUG, max_length=40)]
    version: str

    @field_validator("version")
    @classmethod
    def _version_is_valid(cls, value: str) -> str:
        return _check_version(value)


class _EntryBase(_Model):
    title: Title
    severity: Severity
    summary: Annotated[str, Field(max_length=MAX_SUMMARY_LENGTH)]
    steps: Annotated[list[Annotated[str, Field(max_length=MAX_STEP_LENGTH)]], Field(min_length=1)]
    snippets: list[Snippet] = Field(default_factory=list, max_length=MAX_SNIPPETS)
    references: Annotated[list[HttpsUrl], Field(min_length=1, max_length=MAX_REFERENCES)]
    last_reviewed: date
    cwe: list[Annotated[str, Field(pattern=r"^CWE-\d+$")]] = Field(default_factory=list)
    owasp: Annotated[str, Field(pattern=r"^A\d{2}:\d{4}$")] | None = None

    @field_validator("title")
    @classmethod
    def _title_is_text(cls, value: str) -> str:
        return _check_text(value, multiline=False)

    @field_validator("summary")
    @classmethod
    def _summary_is_text(cls, value: str) -> str:
        return _check_text(value, multiline=True)

    @field_validator("steps")
    @classmethod
    def _steps_are_text(cls, values: list[str]) -> list[str]:
        if len(values) > MAX_STEPS:
            raise ValueError(f"au plus {MAX_STEPS} étapes")
        return [_check_text(value, multiline=False) for value in values]

    @field_validator("references")
    @classmethod
    def _references_are_https(cls, values: list[str]) -> list[str]:
        if len(set(values)) != len(values):
            raise ValueError("références en double")
        return [_check_https_url(value) for value in values]


class CVEEntry(_EntryBase):
    """Remédiation propre à une CVE précise (recherche par identifiant exact)."""

    kind: Literal["cve"]
    id: Annotated[str, Field(pattern=_CVE_ID)]
    fixed_in: list[FixedVersion] = Field(default_factory=list)


class ConfigEntry(_EntryBase):
    """Remédiation d'une exposition de configuration, associée à une sonde par identifiant exact."""

    kind: Literal["config"]
    id: Annotated[str, Field(pattern=_CONFIG_ID)]

    @field_validator("id")
    @classmethod
    def _id_is_not_a_cve(cls, value: str) -> str:
        if value.startswith("CVE-"):
            raise ValueError("le préfixe CVE- est réservé aux entrées de type cve")
        return value


class ComponentEntry(_EntryBase):
    """Règle de composant : nom + plage de versions affectées -> passer à la version corrigée."""

    kind: Literal["component"]
    id: Annotated[str, Field(pattern=_SLUG, max_length=80)]
    component: Annotated[str, Field(pattern=_SLUG, max_length=40)]
    affected: VersionRange
    fixed_in: str
    # Vrai si le logiciel est livré par des paquets de distribution qui rétroportent les
    # correctifs : le numéro de version annoncé ne prouve alors pas l'état des correctifs.
    # Choix explicite requis.
    backport_risk: bool

    @field_validator("fixed_in")
    @classmethod
    def _fixed_in_is_a_version(cls, value: str) -> str:
        return _check_version(value)

    @model_validator(mode="after")
    def _rule_is_coherent(self) -> Self:
        if not self.id.startswith(f"{self.component}-"):
            raise ValueError(f"l'identifiant doit commencer par « {self.component}- »")
        if self.affected.contains(self.fixed_in):
            raise ValueError("fixed_in ne doit pas appartenir à la plage de versions affectées")
        return self


KnowledgeEntry = CVEEntry | ConfigEntry | ComponentEntry


class KnowledgeDocument(RootModel[KnowledgeEntry]):
    """Contenu d'un fichier de la base : le champ « kind » désigne le type d'entrée."""

    root: Annotated[KnowledgeEntry, Field(discriminator="kind")]


# Dossier de la base dans lequel chaque type d'entrée doit se trouver.
KIND_DIRECTORIES: dict[str, str] = {"cve": "cves", "config": "config", "component": "components"}
