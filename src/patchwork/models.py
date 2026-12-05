from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class Confidence(StrEnum):
    CONFIRMED = "confirmed"
    PROBABLE = "probable"
    POSSIBLE = "possible"


@dataclass(frozen=True, slots=True)
class Evidence:
    url: str
    source: str
    detail: str


@dataclass(frozen=True, slots=True)
class Component:
    name: str
    version: str | None
    evidence: tuple[Evidence, ...]
    confidence: Confidence


@dataclass(frozen=True, slots=True)
class TLSMetadata:
    protocol_version: str
    cipher_suite: str
    certificate_verified: bool
    certificate_not_before: datetime | None
    certificate_not_after: datetime | None


@dataclass(frozen=True, slots=True)
class HttpObservation:
    url: str
    status_code: int
    headers: tuple[tuple[str, str], ...]
    content: bytes
    redirect_urls: tuple[str, ...]
    tls: TLSMetadata | None

    def header_values(self, name: str) -> tuple[str, ...]:
        normalized_name = name.lower()
        return tuple(value for key, value in self.headers if key == normalized_name)


@dataclass(frozen=True, slots=True)
class CookieObservation:
    name: str
    source_url: str
    domain: str | None
    path: str | None
    secure: bool
    http_only: bool
    same_site: str | None


@dataclass(frozen=True, slots=True)
class ReconObservation:
    http: HttpObservation
    cookies: tuple[CookieObservation, ...]
