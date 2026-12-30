"""Adaptation par IA locale côté CLI : exécutée avant la construction du rapport.

Le service d'adaptation (``patchwork.ai.service``) est asynchrone et la construction du rapport ne
l'est pas : ce module adapte d'abord toutes les remédiations de CVE et de composant, puis fournit au
rapport un accès synchrone aux résultats (``AIReportContext``). C'est, avec ``report/build.py``, le
module hors de ``ai/`` qui importe ``patchwork.ai``, sauf ``check_ai.py`` ; le fournisseur est
toujours un programme de cet ordinateur, sur le loopback (aucun fournisseur distant).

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
from dataclasses import dataclass, replace
from pathlib import Path

from patchwork.ai.loopback import (
    ONLINE_MODEL,
    LoopbackAddress,
    is_model_name,
    is_online_model,
    parse_address,
)
from patchwork.ai.ollama import DEFAULT_MODEL, OllamaProvider
from patchwork.ai.openai_format import OpenAIFormatProvider
from patchwork.ai.programs import OLLAMA, PROGRAMS, Program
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
from patchwork.settings import (
    DEFAULT,
    MODEL,
    NVD_KEY,
    PROVIDER,
    PROVIDERS,
    URL,
    Settings,
    SettingsError,
)

# Erreurs de stockage prévues : rien d'autre n'est absorbé.
STORAGE_ERRORS = (sqlite3.Error, OSError)
CACHE_WARNING = (
    "the local AI cache is unusable (it cannot be read or written): it is not "
    "used for the rest of the scan, which continues."
)
Pair = tuple[Remediation, Component]
_URL_EXAMPLE = "http://127.0.0.1:8080/v1"


class AIConfigError(ValueError):
    """Réglage de l'IA refusé avant tout scan (message fixe, sans donnée de scan)."""


def make_provider(model: str, program: Program = OLLAMA, url: str | None = None) -> AIProvider:
    """Connector of a program of this computer; refuses an invalid model name or address."""
    base_url = url or program.default_url or ""
    try:
        if program is OLLAMA:
            return OllamaProvider(base_url=base_url, model=model)
        return OpenAIFormatProvider(program, base_url=base_url, model=model)
    except ProviderConfigError as error:
        raise AIConfigError(str(error)) from None


@dataclass(frozen=True, slots=True)
class AIPlan:
    """Réglages validés de l'IA locale, préparés avant le scan (aucune requête n'est envoyée)."""

    provider: AIProvider
    label: str
    model: str
    use_cache: bool


@dataclass(frozen=True, slots=True)
class LocalAI:
    """The AI that the settings choose. ``None`` for what the user must still write."""

    program: Program
    program_source: str
    address: LoopbackAddress | None
    address_source: str
    file_found: bool
    model: str | None = None
    model_source: str = DEFAULT

    def required_address(self) -> LoopbackAddress:
        if self.address is None:
            raise SettingsError(
                f"{URL} is not set: {PROVIDER}={self.program.name} needs the address of your "
                f"program. Example: {_URL_EXAMPLE}."
            )
        return self.address


def _program(settings: Settings) -> LocalAI:
    """The program and its address, without the model."""
    name, source = settings.provider()
    program = PROGRAMS[name]
    setting = settings.get(URL)
    url = program.default_url if setting is None else setting.value.get_secret_value()
    try:
        address = None if url is None else parse_address(url, program)
    except ProviderConfigError:
        assert setting is not None  # the default addresses are valid
        example = program.default_url or _URL_EXAMPLE
        raise setting.refused(
            f"is not an address of this computer that {program.label} can have. Example: {example}."
        ) from None
    return LocalAI(
        program,
        source,
        address,
        DEFAULT if setting is None else setting.source,
        settings.file_found,
    )


def local_ai(settings: Settings) -> LocalAI:
    """The AI, its address and its model; ``SettingsError`` if one of these settings is refused."""
    ai = _program(settings)
    setting = settings.get(MODEL)
    if setting is None:
        return replace(ai, model=DEFAULT_MODEL if ai.program is OLLAMA else None)
    model = setting.value.get_secret_value()
    if not is_model_name(model):
        raise setting.refused(f"is not a valid model name. Example: {DEFAULT_MODEL}.")
    if is_online_model(model):
        raise setting.refused(ONLINE_MODEL)
    return replace(ai, model=model, model_source=setting.source)


def prepare_ai(model: str | None, *, no_cache: bool, settings: Settings) -> AIPlan:
    """Checks the settings of the local AI. ``model`` is the option, which comes first.

    ``AIConfigError`` if the option is invalid, ``SettingsError`` for a setting.
    """
    ai = local_ai(settings) if model is None else replace(_program(settings), model=model)
    address = ai.required_address()
    if ai.model is None:
        raise SettingsError(
            f"{MODEL} is not set: {ai.program.label} needs the name of a model. To see the names: "
            "patchwork ai test"
        )
    return AIPlan(
        provider=make_provider(ai.model, ai.program, str(address)),
        label=ai.program.label,
        model=ai.model,
        use_cache=not no_cache,
    )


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


def status_lines(cache_path: Path, settings_path: Path, settings: Settings) -> tuple[str, ...]:
    """The settings, then the state of the AI layer (``patchwork ai status``). Sends no request.

    ``SettingsError`` if a setting is refused, as during a scan. The key is never shown.
    """
    ai = local_ai(settings)
    label = ai.program.label
    address = "not set" if ai.address is None else f"{ai.address} ({ai.address_source})"
    model = (
        "not set (to see the names: patchwork ai test)"
        if ai.model is None
        else f"{ai.model} ({ai.model_source})"
    )
    install = ' with "ollama pull"' if ai.program is OLLAMA else ""
    settings.nvd_key()  # refused here as during a scan
    key = settings.get(NVD_KEY)
    cache = f"{cache_path} ({'present' if cache_path.exists() else 'absent'})"
    return (
        f"Settings file: {settings_path} ({'found' if settings.file_found else 'not found'})",
        f"AI: {ai.program.name} ({ai.program_source})",
        f"Address: {address}",
        f"Model: {model}",
        f"NVD key: {'not set' if key is None else f'found ({key.source})'}",
        "Optional AI layer: off by default; no scan uses it without --ai local.",
        f"Local provider: {label}, on a loopback address only.",
        f"Another AI of this computer: {PROVIDER} ({', '.join(PROVIDERS)}).",
        f"Another model: --ai-model for one scan, or {MODEL} in the settings file or in the "
        f"environment. Patchwork never downloads a model: install it yourself{install}.",
        f"Cache of adapted texts: {cache}, valid {CACHE_TTL_SECONDS // 86_400} days; "
        "--no-ai-cache bypasses it.",
        f"Limits: {DEFAULT_TIMEOUT_SECONDS:g} s per call, output of at most "
        f"{MAX_RAW_BYTES // 1024} KiB; after {FAILURE_LIMIT} consecutive errors, the provider is "
        "no longer called.",
        "Fallback: if the AI is unavailable or rejected, the knowledge-base text is kept, with "
        "a warning, without changing the exit code.",
        "Remote provider: not available.",
        f"This command sends no request: it checks neither that {label} is running nor that the "
        "model is installed. To check them: patchwork ai test",
    )
