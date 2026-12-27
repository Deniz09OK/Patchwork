"""Adaptation par IA locale côté CLI : exécutée avant la construction du rapport.

Le service d'adaptation (``patchwork.ai.service``) est asynchrone et la construction du rapport ne
l'est pas : ce module adapte d'abord toutes les remédiations de CVE et de composant, puis fournit au
rapport un accès synchrone aux résultats (``AIReportContext``). C'est, avec ``report/build.py``, le
seul module hors de ``ai/`` qui importe ``patchwork.ai`` ; le fournisseur est toujours Ollama sur le
loopback (aucun fournisseur distant).

Dégradation, sans jamais modifier un code de sortie :

- fournisseur indisponible, lent ou réponse rejetée : repli sur le texte de la base, avec les
  avertissements fixes du service (aucun prompt, réponse ni message de serveur) ;
- panne de **stockage** du cache (``sqlite3.Error`` ou ``OSError`` : fichier verrouillé, disque,
  fichier illisible) : le cache n'est plus utilisé pour la suite du scan et un avertissement fixe
  est affiché. Seules ces deux familles d'erreurs sont absorbées : une erreur de programmation, une
  annulation ou toute autre exception se propage.
"""

import sqlite3
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from patchwork.ai.ollama import DEFAULT_BASE_URL, DEFAULT_MODEL, OllamaProvider
from patchwork.ai.provider import AIProvider
from patchwork.ai.service import (
    CACHE_TTL_SECONDS,
    DEFAULT_TIMEOUT_SECONDS,
    FAILURE_LIMIT,
    AdaptationOutcome,
    AdaptationService,
    TextCache,
)
from patchwork.ai.types import ProviderConfigError
from patchwork.ai.validate import MAX_RAW_BYTES
from patchwork.cve.service import CVEAssessment
from patchwork.models import Component, Remediation
from patchwork.remediation.engine import RemediationEngine
from patchwork.report.build import AIReportContext

# Erreurs de stockage prévues : rien d'autre n'est absorbé.
STORAGE_ERRORS = (sqlite3.Error, OSError)
CACHE_WARNING = (
    "the local AI cache is unusable (it cannot be read or written): it is not "
    "used for the rest of the scan, which continues."
)
Pair = tuple[Remediation, Component]


class AIConfigError(ValueError):
    """Réglage de l'IA refusé avant tout scan (message fixe, sans donnée de scan)."""


def make_provider(model: str) -> AIProvider:
    """Fournisseur local Ollama (loopback seulement) ; refuse un nom de modèle invalide."""
    try:
        return OllamaProvider(model=model)
    except ProviderConfigError as error:
        raise AIConfigError(str(error)) from None


@dataclass(frozen=True, slots=True)
class AIPlan:
    """Réglages validés de l'IA locale, préparés avant le scan (aucune requête n'est envoyée)."""

    provider: AIProvider
    model: str
    use_cache: bool


def prepare_ai(model: str | None, *, no_cache: bool) -> AIPlan:
    """Valide les réglages de l'IA locale ; ``AIConfigError`` si le modèle est invalide."""
    chosen = DEFAULT_MODEL if model is None else model
    return AIPlan(provider=make_provider(chosen), model=chosen, use_cache=not no_cache)


class GuardedCache:
    """Cache dont une panne de stockage désactive l'usage sans interrompre le scan.

    Le cache n'est ouvert qu'à la première utilisation. Après la première panne (ouverture, lecture
    ou écriture), il n'est plus touché : ``get`` renvoie ``None`` et ``set`` ne fait rien.
    """

    def __init__(self, open_cache: Callable[[], TextCache]) -> None:
        self._open = open_cache
        self._cache: TextCache | None = None
        self.failed = False

    def _usable(self) -> TextCache | None:
        if self.failed:
            return None
        if self._cache is None:
            try:
                self._cache = self._open()
            except STORAGE_ERRORS:
                self.failed = True
                return None
        return self._cache

    def get(self, source: str, key: str, *, ttl_seconds: int) -> str | None:
        cache = self._usable()
        if cache is None:
            return None
        try:
            return cache.get(source, key, ttl_seconds=ttl_seconds)
        except STORAGE_ERRORS:
            self.failed = True
            return None

    def set(self, source: str, key: str, payload: str) -> None:
        cache = self._usable()
        if cache is None:
            return
        try:
            cache.set(source, key, payload)
        except STORAGE_ERRORS:
            self.failed = True


@dataclass(frozen=True, slots=True)
class AIRun:
    """Résultat de l'adaptation, prêt pour le rapport et pour l'affichage.

    ``adapted`` and ``fallback`` count each place of the report, as its ``ai`` block does.
    """

    context: AIReportContext
    provider: str
    model: str
    adapted: int
    fallback: int
    # Avertissements de repli distincts et triés : textes fixes du service seulement.
    warnings: tuple[str, ...]
    cache_failed: bool


def _places(
    engine: RemediationEngine, components: Iterable[Component], assessment: CVEAssessment | None
) -> list[Pair]:
    """The remediation and the component of each place of the report: two can be the same."""
    found: list[Pair] = [
        (engine.remediate_component(component), component) for component in components
    ]
    if assessment is not None:
        found += [(engine.remediate(finding), finding.component) for finding in assessment.findings]
    return found


async def adapt_remediations(
    engine: RemediationEngine,
    components: Sequence[Component],
    assessment: CVEAssessment | None,
    *,
    plan: AIPlan,
    open_cache: Callable[[], TextCache],
) -> AIRun:
    """Adapte chaque remédiation de CVE ou de composant, l'une après l'autre et une seule fois.

    ``plan.use_cache=False`` contourne le cache : ni lecture, ni écriture, et il n'est pas ouvert.
    Le fournisseur n'est appelé qu'après le cache, et plus du tout après deux erreurs consécutives
    (règle du service).
    """
    provider, model = plan.provider, plan.model
    cache = GuardedCache(open_cache) if plan.use_cache else None
    service = AdaptationService(provider, cache=cache, use_cache=plan.use_cache, model_id=model)
    outcomes: dict[Pair, AdaptationOutcome] = {}
    places = _places(engine, components, assessment)
    for remediation, component in dict.fromkeys(places):
        outcomes[(remediation, component)] = await service.adapt(remediation, component)

    def outcome_for(remediation: Remediation, component: Component) -> AdaptationOutcome:
        return outcomes[(remediation, component)]  # absent : bug du constructeur, qui se propage

    results = [outcomes[place] for place in places]
    return AIRun(
        context=AIReportContext(provider=provider.name, model=model, outcome_for=outcome_for),
        provider=provider.name,
        model=model,
        adapted=sum(1 for item in results if item.adapted is not None),
        fallback=sum(1 for item in results if item.warning is not None),
        warnings=tuple(sorted({item.warning for item in results if item.warning is not None})),
        cache_failed=cache.failed if cache is not None else False,
    )


def status_lines(cache_path: Path) -> tuple[str, ...]:
    """État de la couche IA, sans aucune requête (``patchwork ai status``)."""
    cache = f"{cache_path} ({'present' if cache_path.exists() else 'absent'})"
    return (
        "Optional AI layer: off by default; no scan uses it without --ai local.",
        f"Local provider: Ollama on a loopback address only ({DEFAULT_BASE_URL}).",
        f"Default model: {DEFAULT_MODEL} (--ai-model for another name). Patchwork never "
        'downloads a model: install it yourself with "ollama pull".',
        f"Cache of adapted texts: {cache}, valid {CACHE_TTL_SECONDS // 86_400} days; "
        "--no-ai-cache bypasses it.",
        f"Limits: {DEFAULT_TIMEOUT_SECONDS:g} s per call, output of at most "
        f"{MAX_RAW_BYTES // 1024} KiB; after {FAILURE_LIMIT} consecutive errors, the provider is "
        "no longer called.",
        "Fallback: if the AI is unavailable or rejected, the knowledge-base text is kept, with "
        "a warning, without changing the exit code.",
        "Remote provider: not available.",
        "This command sends no request: it checks neither that Ollama is running nor that the "
        "model is installed.",
    )
