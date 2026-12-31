"""Asks the AI to explain a validated remediation, or keeps the text of the base alone.

Le service ne produit jamais de remédiation : il reçoit une ``Remediation`` de la base (CVE ou
composant seulement) et renvoie un ``AdaptationOutcome`` qui la contient **inchangée** ;
l'explication, quand elle existe, est à part (``adapted``) et n'est jamais fusionnée dans
la remédiation. Il n'ajoute donc ni code, ni extrait, ni fait au résultat validé.

Repli sur le texte de la base (``adapted`` vaut ``None``, avec un avertissement, sans effet sur un
code de sortie) quand l'IA est désactivée, quand le fournisseur est indisponible ou lent, quand sa
réponse est rejetée par ``validate_output`` ou quand une donnée n'est pas sûre. Seules les erreurs
prévues, ``AIError`` et ses sous-classes, déclenchent un repli : toute autre exception (erreur de
programmation, de stockage du cache, annulation) se propage et n'est jamais masquée.

Cache local de 30 jours, clé = empreinte du prompt, du fournisseur et du modèle. Seule une sortie
**validée** est écrite ; une sortie rejetée, une erreur ou un repli n'écrivent jamais rien. Une
entrée lue est **revalidée** contre la requête : une entrée corrompue ou falsifiée est un échec de
lecture, pas un résultat. Le cache est contourné (ni lu, ni écrit) avec ``use_cache=False``.

Après ``FAILURE_LIMIT`` erreurs consécutives du fournisseur, il n'est plus appelé pour le reste de
la vie du service : un serveur absent ou trop lent ne coûte pas un délai par résultat. An error that
is ``final`` (a refused key, no credit left...) has the same effect the first time, and so has an AI
of this computer that exceeds its time limit: the next texts would be as slow.
"""

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal, Protocol

from patchwork.ai.prompt import build_prompt, prompt_digest
from patchwork.ai.provider import AIProvider, time_limit
from patchwork.ai.types import (
    AdaptationRequest,
    AdaptedText,
    AIDisabledError,
    AIError,
    Language,
    OutputRejectedError,
    Platform,
    ProviderError,
    ProviderProblem,
    UnsafeInputError,
)
from patchwork.ai.validate import MAX_RAW_BYTES, validate_output
from patchwork.models import Component, Remediation, RemediationMatch

CACHE_SOURCE = "ai"
CACHE_TTL_SECONDS = 30 * 24 * 60 * 60  # 30 jours
CACHE_KEY_VERSION = 1
FAILURE_LIMIT = 2


def text_key(remediation: Remediation, component: Component) -> str | None:
    """Identifies the text that ``adapt`` would ask for, or ``None`` if it would ask for none."""
    try:
        return prompt_digest(
            build_prompt(AdaptationRequest.from_remediation(remediation, component))
        )
    except UnsafeInputError:
        return None


class TextCache(Protocol):
    """Cache de texte local (``patchwork.cve.cache.SQLiteCache`` convient tel quel)."""

    def get(self, source: str, key: str, *, ttl_seconds: int) -> str | None:
        """Texte encore frais, sinon ``None`` (jamais une donnée périmée)."""
        ...

    def set(self, source: str, key: str, payload: str) -> None: ...


class Fallback(StrEnum):
    """Pourquoi le texte de la base est conservé. Codes fermés, sans contenu."""

    NOT_ELIGIBLE = "not_eligible"  # aucune remédiation de CVE ou de composant : rien à adapter
    DISABLED = "disabled"
    UNSAFE_INPUT = "unsafe_input"
    UNAVAILABLE = "unavailable"  # fournisseur injoignable, lent ou réponse invalide
    REJECTED = "rejected"  # sortie refusée par le validateur
    ERROR = "error"  # autre erreur prévue de la couche IA


_WARNINGS = {
    Fallback.DISABLED: "AI is disabled",
    Fallback.UNSAFE_INPUT: "some data of the entry cannot be sent to the model",
    Fallback.UNAVAILABLE: "the AI provider is unavailable or returned an invalid response",
    Fallback.REJECTED: "the model response was rejected by the checks",
    Fallback.ERROR: "the AI layer reported an error",
}


@dataclass(frozen=True, slots=True)
class AdaptationOutcome:
    """Résultat d'une adaptation. ``remediation`` est toujours celle de la base, inchangée."""

    remediation: Remediation
    adapted: AdaptedText | None
    fallback: Fallback | None
    warning: str | None
    from_cache: bool = False

    @property
    def source(self) -> Literal["kb", "kb+ai"]:
        return "kb+ai" if self.adapted is not None else "kb"


class AdaptationService:
    """Adapte des remédiations de CVE ou de composant, avec repli et cache de 30 jours.

    ``on_request`` receives the ``text_key`` of each text just before the AI is really called.
    """

    def __init__(
        self,
        provider: AIProvider,
        *,
        cache: TextCache | None = None,
        use_cache: bool = True,
        model_id: str = "",
        timeout_seconds: float | None = None,
        max_output_bytes: int = MAX_RAW_BYTES,
        on_request: Callable[[str], None] | None = None,
    ) -> None:
        self._provider = provider
        self._cache = cache if use_cache else None
        self._model_id = model_id
        self._timeout_seconds = (
            time_limit(provider.kind) if timeout_seconds is None else timeout_seconds
        )
        self._on_request = on_request
        self._max_output_bytes = max_output_bytes
        self._failures = 0
        # The errors of the provider, without repetition: fixed messages only.
        self.problems: dict[str, ProviderError] = {}

    @property
    def given_up(self) -> bool:
        """True if the provider is no longer called."""
        return self._failures >= FAILURE_LIMIT

    async def adapt(
        self,
        remediation: Remediation,
        component: Component,
        *,
        language: Language = "en",
        platform: Platform | None = None,
    ) -> AdaptationOutcome:
        if not remediation.available or remediation.match not in {
            RemediationMatch.CVE,
            RemediationMatch.COMPONENT,
        }:
            return _fallback(remediation, Fallback.NOT_ELIGIBLE)
        try:
            request = AdaptationRequest.from_remediation(
                remediation, component, language=language, platform=platform
            )
            prompt = build_prompt(request)
        except UnsafeInputError:
            return _fallback(remediation, Fallback.UNSAFE_INPUT)

        digest = prompt_digest(prompt)
        key = self._cache_key(digest)
        cached = self._read(key, request)
        if cached is not None:
            return AdaptationOutcome(remediation, cached, None, None, from_cache=True)
        if self.given_up:
            return _fallback(remediation, Fallback.UNAVAILABLE)

        if self._on_request is not None:
            self._on_request(digest)
        try:
            raw = await self._provider.generate(
                prompt,
                max_output_bytes=self._max_output_bytes,
                timeout_seconds=self._timeout_seconds,
            )
            adapted = validate_output(raw, request)
        except AIDisabledError:
            return _fallback(remediation, Fallback.DISABLED)
        except OutputRejectedError:
            self._failures = 0  # le fournisseur a répondu : c'est le texte qui est refusé
            return _fallback(remediation, Fallback.REJECTED)
        except ProviderError as error:
            self.problems.setdefault(str(error), error)
            if error.problem is ProviderProblem.REFUSAL:
                self._failures = 0  # it answers: only this text is refused
                return _fallback(remediation, Fallback.UNAVAILABLE)
            too_slow = error.problem is ProviderProblem.LATE and self._provider.kind != "remote"
            self._failures = FAILURE_LIMIT if error.final or too_slow else self._failures + 1
            return _fallback(remediation, Fallback.UNAVAILABLE)
        except AIError:
            return _fallback(remediation, Fallback.ERROR)

        self._failures = 0
        if self._cache is not None:
            self._cache.set(CACHE_SOURCE, key, raw)  # seule une sortie validée est écrite
        return AdaptationOutcome(remediation, adapted, None, None)

    def _cache_key(self, digest: str) -> str:
        material = json.dumps(
            [CACHE_KEY_VERSION, digest, self._provider.name, self._model_id], ensure_ascii=True
        )
        return hashlib.sha256(material.encode("ascii")).hexdigest()

    def _read(self, key: str, request: AdaptationRequest) -> AdaptedText | None:
        if self._cache is None:
            return None
        payload = self._cache.get(CACHE_SOURCE, key, ttl_seconds=CACHE_TTL_SECONDS)
        if payload is None:
            return None
        try:
            return validate_output(payload, request)
        except OutputRejectedError:
            return None  # entrée corrompue ou falsifiée : comme absente, jamais utilisée


def _fallback(remediation: Remediation, reason: Fallback) -> AdaptationOutcome:
    if reason is Fallback.NOT_ELIGIBLE:
        return AdaptationOutcome(remediation, None, reason, None)
    warning = f"AI explanation skipped: {_WARNINGS[reason]}; the knowledge-base text is kept."
    return AdaptationOutcome(remediation, None, reason, warning)
