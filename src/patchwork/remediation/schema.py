"""Schéma de la base de remédiation (données YAML, relues via des PR).

La base est de la donnée, pas du code : chaque fichier décrit une entrée validée par ce schéma.
Les identifiants, les clés et le texte destiné à l'utilisateur sont en anglais.
"""

import re
import unicodedata
from datetime import date
from itertools import pairwise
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
        raise ValueError("the text must not be empty")
    allowed = _ALLOWED_CONTROL_CHARACTERS if multiline else frozenset()
    for character in value:
        if unicodedata.category(character).startswith("C") and character not in allowed:
            raise ValueError(f"forbidden control character (U+{ord(character):04X})")
    return value


def _check_version(value: str) -> str:
    try:
        Version(value)
    except InvalidVersion:
        raise ValueError(f"invalid version: {value!r}") from None
    return value


def _branch(version: str) -> tuple[int, ...]:
    """The first two numbers of a version: 6.4 for 6.4.15, and for 6.4."""
    return (*Version(version).release, 0)[:2]


def _check_https_url(value: str) -> str:
    if re.search(r"\s", value):
        raise ValueError("the URL must not contain spaces")
    parts = urlsplit(value)
    if parts.scheme != "https":
        raise ValueError("only https:// URLs are allowed")
    if not parts.hostname:
        raise ValueError("the URL must contain a host name")
    if parts.username is not None or parts.password is not None:
        raise ValueError("the URL must not contain credentials")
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
            raise ValueError("the range must have at least one bound")
        if all(starts) or all(ends):
            raise ValueError("a range can only have one start bound and one end bound")
        start = next((value for value in starts if value), None)
        end = next((value for value in ends if value), None)
        if start is not None and end is not None and Version(start) > Version(end):
            raise ValueError("the start bound is later than the end bound")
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
            raise ValueError(f"at most {MAX_STEPS} steps")
        return [_check_text(value, multiline=False) for value in values]

    @field_validator("references")
    @classmethod
    def _references_are_https(cls, values: list[str]) -> list[str]:
        if len(set(values)) != len(values):
            raise ValueError("duplicate references")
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
            raise ValueError("the CVE- prefix is reserved for entries of type cve")
        return value


class ComponentEntry(_EntryBase):
    """Règle de composant : nom + plage de versions affectées -> passer à la version corrigée."""

    kind: Literal["component"]
    id: Annotated[str, Field(pattern=_SLUG, max_length=80)]
    component: Annotated[str, Field(pattern=_SLUG, max_length=40)]
    affected: VersionRange
    fixed_in: str
    # Every CVE that fixed_in fixes, according to the references. The engine reads this list, and
    # never the texts: they can name another CVE without presenting it as fixed.
    cves: Annotated[list[Annotated[str, Field(pattern=_CVE_ID)]], Field(min_length=1)]
    # For each older branch that still receives fixes, its first version without a known flaw. This
    # version and the next ones of the branch are not affected. The report only shows fixed_in.
    also_fixed_in: list[str] = Field(default_factory=list)
    # Vrai si le logiciel est livré par des paquets de distribution qui rétroportent les
    # correctifs : le numéro de version annoncé ne prouve alors pas l'état des correctifs.
    # Choix explicite requis.
    backport_risk: bool

    @field_validator("fixed_in")
    @classmethod
    def _fixed_in_is_a_version(cls, value: str) -> str:
        return _check_version(value)

    @field_validator("also_fixed_in")
    @classmethod
    def _also_fixed_in_is_sorted(cls, values: list[str]) -> list[str]:
        for value in values:
            _check_version(value)
        for previous, current in pairwise(values):
            if Version(previous) > Version(current):
                raise ValueError(f"the list must be sorted: {current} comes before {previous}")
            if _branch(previous) == _branch(current):
                raise ValueError(f"{previous} and {current} are in the same branch")
        return values

    @field_validator("cves")
    @classmethod
    def _cves_are_sorted(cls, values: list[str]) -> list[str]:
        for previous, current in pairwise(values):
            if previous == current:
                raise ValueError(f"{current} is there twice")
            if previous > current:
                raise ValueError(f"the list must be sorted: {current} comes before {previous}")
        return values

    @model_validator(mode="after")
    def _rule_is_coherent(self) -> Self:
        if not self.id.startswith(f"{self.component}-"):
            raise ValueError(f'the identifier must start with "{self.component}-"')
        if self.affected.contains(self.fixed_in):
            raise ValueError("fixed_in must not belong to the affected version range")
        for version in self.also_fixed_in:
            if not self.affected.contains(version):
                raise ValueError(f"also_fixed_in: {version} is not in the affected version range")
            if _branch(version) == _branch(self.fixed_in):
                raise ValueError(f"also_fixed_in: {version} is in the branch of fixed_in")
        return self

    def affects(self, version: str) -> bool:
        """Whether a version is affected: in the range, and without the fixes of its branch."""
        return self.affected.contains(version) and not any(
            _branch(fixed) == _branch(version) and Version(fixed) <= Version(version)
            for fixed in self.also_fixed_in
        )


KnowledgeEntry = CVEEntry | ConfigEntry | ComponentEntry


class KnowledgeDocument(RootModel[KnowledgeEntry]):
    """Contenu d'un fichier de la base : le champ « kind » désigne le type d'entrée."""

    root: Annotated[KnowledgeEntry, Field(discriminator="kind")]


# Dossier de la base dans lequel chaque type d'entrée doit se trouver.
KIND_DIRECTORIES: dict[str, str] = {"cve": "cves", "config": "config", "component": "components"}
