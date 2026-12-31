"""Explications par IA côté CLI : demandées avant la construction du rapport.

Le service d'adaptation (``patchwork.ai.service``) est asynchrone et la construction du rapport ne
l'est pas : ce module fait d'abord expliquer toutes les remédiations de CVE et de composant, puis
fournit au rapport un accès synchrone aux résultats (``AIReportContext``). C'est, avec
``report/build.py``, le module hors de ``ai/`` qui importe ``patchwork.ai``, sauf
``check_ai.py`` ; le fournisseur est un programme de cet ordinateur, ou un
service en ligne si l'utilisateur l'a demandé et accepté.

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

from pydantic import SecretStr

from patchwork.ai.anthropic_format import AnthropicProvider
from patchwork.ai.exchange import CUT_ADVICE, is_model_name, looks_like_key
from patchwork.ai.loopback import ONLINE_MODEL, LoopbackAddress, is_online_model, parse_address
from patchwork.ai.ollama import DEFAULT_MODEL, OllamaProvider
from patchwork.ai.online import OnlineAddress, OnlineProvider, parse_online_address
from patchwork.ai.openai_format import OpenAIFormatProvider
from patchwork.ai.programs import OLLAMA, PROGRAMS, SERVICES, Program, Service
from patchwork.ai.provider import AIProvider, time_limit
from patchwork.ai.service import (
    CACHE_TTL_SECONDS,
    FAILURE_LIMIT,
    AdaptationOutcome,
    AdaptationService,
    TextCache,
    text_key,
)
from patchwork.ai.types import ProviderConfigError, ProviderProblem
from patchwork.ai.validate import MAX_RAW_BYTES
from patchwork.cve.service import CVEAssessment
from patchwork.models import Component, Remediation
from patchwork.remediation.engine import RemediationEngine
from patchwork.report.build import AIReportContext
from patchwork.settings import (
    DEFAULT,
    KEYS,
    LOCAL_PROVIDERS,
    MODEL,
    NVD_KEY,
    ONLINE,
    ONLINE_PROVIDERS,
    PROVIDER,
    URL,
    Setting,
    Settings,
    SettingsError,
)

# Erreurs de stockage prévues : rien d'autre n'est absorbé.
STORAGE_ERRORS = (sqlite3.Error, OSError)
CACHE_WARNING = (
    "the local cache of the AI is unusable (it cannot be read or written): it is not "
    "used for the rest of the scan, which continues."
)
Pair = tuple[Remediation, Component]
TEST_COMMAND = "patchwork ai test"
_EXAMPLE = "http://127.0.0.1:8080/v1"
_ONLINE_EXAMPLE = "https://ai.example.com/v1"
MODEL_OPTION = "--ai-model"
OLLAMA_MODEL = DEFAULT_MODEL
KEY_AS_MODEL = "looks like a key: write the name of a model there, and never share this key."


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
    """Réglages validés de l'IA, préparés avant le scan (aucune requête n'est envoyée)."""

    provider: AIProvider
    label: str
    model: str
    use_cache: bool
    host: str | None = None  # where the texts go, for an online AI
    test_command: str = TEST_COMMAND  # tries the same model as the scan


@dataclass(frozen=True, slots=True)
class ChosenAI:
    """The AI that the settings choose. ``None`` for what the user must still write."""

    program: Program | Service
    program_source: str
    address: LoopbackAddress | OnlineAddress | None
    address_source: str
    settings: Settings
    model: str | None = None
    model_source: str = DEFAULT

    @property
    def online(self) -> bool:
        return isinstance(self.program, Service)

    @property
    def time_limit(self) -> float:
        """The seconds that it has for one text."""
        return time_limit("remote" if self.online else "local")

    @property
    def model_by_option(self) -> bool:
        """True if the model comes from ``--ai-model``, not from the settings."""
        return self.model_source == MODEL_OPTION

    @property
    def shown_address(self) -> str:
        """Only the host for an online AI: its path can hold the number of an account."""
        return self.address.host if isinstance(self.address, OnlineAddress) else str(self.address)

    def require(self) -> None:
        """``SettingsError`` if the address, the agreement or the key is missing."""
        name, label = self.program.name, self.program.label
        if self.address is None:
            what, example = ("service", _ONLINE_EXAMPLE) if self.online else ("program", _EXAMPLE)
            raise SettingsError(
                f"{URL} is not set: {PROVIDER}={name} needs the address of your {what}. "
                f"Example: {example}."
            )
        if not isinstance(self.program, Service):
            return
        if not self.settings.online_agreement()[0]:
            raise SettingsError(
                "Nothing was sent: an online AI needs your agreement.\n"
                "What would leave this computer: the name and the version of each component that "
                "is found, for example nginx 1.18.0, and the text of its fix in Patchwork.\n"
                "What never leaves it: the address of the site, its pages, the report.\n"
                f"Who would receive it: {label} ({self.shown_address}). It also sees your account "
                "and your IP address, and can keep the texts: read its rules.\n"
                f"To agree, write yes for {self.settings.place(ONLINE)}:\n{ONLINE}=yes"
            )
        if self.settings.key(KEYS[name]) is None:
            page = self.program.keys_page
            create = f"To create one: {page}\n" if page else ""
            raise SettingsError(
                f"{KEYS[name]} is not set: {label} needs your own key.\n{create}"
                f"Write it in {self.settings.place(KEYS[name])}."
            )

    def provider(self, on_wait: Callable[[str], None] | None = None) -> AIProvider:
        """The connector, once ``require`` accepts the settings and there is a model."""
        self.require()
        assert self.model is not None
        if isinstance(self.program, Program):
            return make_provider(self.model, self.program, str(self.address))
        assert isinstance(self.address, OnlineAddress)
        connector = AnthropicProvider if self.program.own_format else OnlineProvider
        try:
            return connector(
                self.program,
                address=self.address,
                key=self.key(),
                model=self.model,
                on_wait=on_wait,
            )
        except ProviderConfigError as error:
            raise AIConfigError(str(error)) from None

    def key(self) -> SecretStr:
        """The key of an online service, that ``require`` has already found."""
        key = self.settings.key(KEYS[self.program.name])
        assert key is not None
        return key


def _program(settings: Settings) -> ChosenAI:
    """The AI and its address, without the model."""
    name, source = settings.provider()
    setting = settings.get(URL)
    address: LoopbackAddress | OnlineAddress | None
    program: Program | Service
    if name in SERVICES:
        program, address = _service(name, setting)
    else:
        program, address = _local_program(name, setting)
    return ChosenAI(
        program, source, address, DEFAULT if setting is None else setting.source, settings
    )


def _service(name: str, setting: Setting | None) -> tuple[Service, OnlineAddress | None]:
    service = SERVICES[name]
    if service.default_url is not None:
        if setting is not None:  # the key must never go to another address
            raise setting.refused(
                f"cannot be used with {service.label}, whose address is fixed. Leave it empty, or "
                f"choose {PROVIDER}=other-online."
            )
        return service, parse_online_address(service.default_url)
    if setting is None:
        return service, None
    try:
        return service, parse_online_address(setting.value.get_secret_value())
    except ProviderConfigError:
        raise setting.refused(
            "is not the address of an online service: https, a domain name and a simple path. "
            f"Example: {_ONLINE_EXAMPLE}."
        ) from None


def _local_program(name: str, setting: Setting | None) -> tuple[Program, LoopbackAddress | None]:
    program = PROGRAMS[name]
    if setting is None:
        url = program.default_url
        return program, None if url is None else parse_address(url, program)
    url = setting.value.get_secret_value()
    try:
        return program, parse_address(url, program)
    except ProviderConfigError:
        if program is OLLAMA and (origin := _without_path(url)) is not None:
            raise setting.refused(
                f"has a path, and Ollama needs an address without one. Write {origin}"
            ) from None
        example = program.default_url or _EXAMPLE
        raise setting.refused(
            f"is not an address of this computer that {program.label} can have. Example: {example}."
        ) from None


def _without_path(url: str) -> str | None:
    """The address of this computer without its path, or ``None`` if something else is wrong."""
    try:
        address = parse_address(url, PROGRAMS["other"])
    except ProviderConfigError:
        return None
    return str(replace(address, path=""))


def chosen_ai(settings: Settings) -> ChosenAI:
    """The AI, its address and its model; ``SettingsError`` if one of these settings is refused."""
    ai = _program(settings)
    setting = settings.get(MODEL)
    if setting is None:
        return replace(ai, model=DEFAULT_MODEL if ai.program is OLLAMA else None)
    model = setting.value.get_secret_value()
    if _is_key(model, ai):
        raise setting.refused(KEY_AS_MODEL)
    if not is_model_name(model):
        example = "" if ai.online else f" Example: {DEFAULT_MODEL}."
        raise setting.refused(f"is not a valid model name.{example}")
    if not ai.online and is_online_model(model):
        raise setting.refused(f"names a model that {ONLINE_MODEL}")
    return replace(ai, model=model, model_source=setting.source)


def _is_key(model: str, ai: ChosenAI) -> bool:
    """A key that was pasted as the model would be displayed everywhere."""
    setting = ai.settings.get(KEYS.get(ai.program.name, ""))
    key = "" if setting is None else setting.value.get_secret_value()
    same = key in model if len(key) >= 8 else key == model != ""
    return looks_like_key(model) or same


def ai_with(model: str | None, settings: Settings) -> ChosenAI:
    """The AI of the settings, with the model of the option if there is one: it comes first.

    ``AIConfigError`` if the option holds a key, ``SettingsError`` for a setting. The other rules of
    the option are the ones of the connector.
    """
    if model is None:
        return chosen_ai(settings)
    ai = replace(_program(settings), model=model, model_source=MODEL_OPTION)
    if _is_key(model, ai):
        raise AIConfigError(f"{MODEL_OPTION} {KEY_AS_MODEL}")
    return ai


def model_argument(model: str) -> str:
    """The option for this model, to copy in a terminal: "@" and "~" have a meaning in some."""
    return f'{MODEL_OPTION} "{model}"' if set(model) & {"@", "~"} else f"{MODEL_OPTION} {model}"


def prepare_ai(
    model: str | None,
    *,
    no_cache: bool,
    settings: Settings,
    online: bool = False,
    on_wait: Callable[[str], None] | None = None,
) -> AIPlan:
    """Checks the settings of the AI. ``model`` is the option, which comes first.

    ``online`` is the choice of the scan: it must agree with the settings. ``on_wait`` displays the
    waits that an online service asks for. ``AIConfigError`` if the option is invalid,
    ``SettingsError`` for a setting.
    """
    _check_option(settings, online=online)
    ai = ai_with(model, settings)
    ai.require()
    if ai.model is None:
        raise SettingsError(
            f"{MODEL} is not set: {ai.program.label} needs the name of a model. To see the names: "
            f"{TEST_COMMAND}"
        )
    return AIPlan(
        provider=ai.provider(on_wait),
        label=ai.program.label,
        model=ai.model,
        use_cache=not no_cache,
        host=ai.shown_address if ai.online else None,
        test_command=(
            f"{TEST_COMMAND} {model_argument(ai.model)}" if ai.model_by_option else TEST_COMMAND
        ),
    )


def _check_option(settings: Settings, *, online: bool) -> None:
    name, source = settings.provider()
    if (name in SERVICES) is online:
        return
    if online:
        raise SettingsError(
            f"{PROVIDER} ({source}) is {name}, an AI of this computer: use --ai local, or choose "
            f"an online AI ({', '.join(ONLINE_PROVIDERS)})."
        )
    raise SettingsError(
        f"{PROVIDER} ({source}) is {name}, an online AI: use --ai online. With --ai local, "
        "nothing leaves this computer."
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
    # Why some texts are missing, only for the screen: fixed messages of the connectors.
    problems: tuple[str, ...] = ()
    given_up: bool = False


def _problems(service: AdaptationService) -> tuple[str, ...]:
    return tuple(
        f"{message} {CUT_ADVICE}" if error.problem is ProviderProblem.CUT else message
        for message, error in service.problems.items()
    )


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
    on_text: Callable[[int, int], None] | None = None,
) -> AIRun:
    """Fait expliquer chaque remédiation de CVE ou de composant, l'une après l'autre.

    A text is asked for only once, whatever the answer: its result serves all its places.

    ``plan.use_cache=False`` contourne le cache : ni lecture, ni écriture, et il n'est pas ouvert.
    Le fournisseur n'est appelé qu'après le cache, et plus du tout après deux erreurs consécutives
    (règle du service). ``on_text`` receives the position of a text among the different ones, and
    their number, just before the AI is really called.
    """
    provider, model = plan.provider, plan.model
    cache = GuardedCache(open_cache) if plan.use_cache else None
    places = _places(engine, components, assessment)
    keys = {place: text_key(*place) for place in places}
    texts = dict.fromkeys(key for key in keys.values() if key is not None)
    positions = {key: position for position, key in enumerate(texts, start=1)}

    def on_request(key: str) -> None:
        if on_text is not None:
            on_text(positions[key], len(positions))

    service = AdaptationService(
        provider,
        cache=cache,
        use_cache=plan.use_cache,
        model_id=model,
        on_request=on_request,
    )
    outcomes: dict[Pair, AdaptationOutcome] = {}
    known: dict[str, AdaptationOutcome] = {}
    for place, key in keys.items():
        remediation, component = place
        if key is not None and key in known:
            outcomes[place] = replace(known[key], remediation=remediation)
            continue
        outcomes[place] = await service.adapt(remediation, component)
        if key is not None:
            known[key] = outcomes[place]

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
        problems=_problems(service),
        given_up=service.given_up,
    )


def status_lines(cache_path: Path, settings_path: Path, settings: Settings) -> tuple[str, ...]:
    """The settings, then the state of the AI layer (``patchwork ai status``). Sends no request.

    ``SettingsError`` if a setting is refused, as during a scan. The key is never shown.
    """
    ai = chosen_ai(settings)
    label = ai.program.label
    agreed, agreed_source = settings.online_agreement()
    address = "not set" if ai.address is None else f"{ai.shown_address} ({ai.address_source})"
    model = (
        "not set (to see the names: patchwork ai test)"
        if ai.model is None
        else f"{ai.model} ({ai.model_source})"
    )
    install = ' with "ollama pull"' if ai.program is OLLAMA else ""
    download = (
        "" if ai.online else f" Patchwork never downloads a model: install it yourself{install}."
    )
    stops = "" if ai.online else "one answer that is too late or "
    settings.nvd_key()  # refused here as during a scan
    key = settings.get(NVD_KEY)
    key_lines: tuple[str, ...] = ()
    if ai.online:
        settings.key(KEYS[ai.program.name])
        own_key = settings.get(KEYS[ai.program.name])
        state = "not set" if own_key is None else f"found ({own_key.source})"
        key_lines = (f"Key of {label}: {KEYS[ai.program.name]} {state}",)
    use = (
        f"{label}. The name and version of each component and the text of its fix go to it."
        if ai.online
        else f"{label}, on a loopback address only."
    )
    running = (
        f"neither the key nor the model of {label}"
        if ai.online
        else f"neither that {label} is running nor that the model is installed"
    )
    cache = f"{cache_path} ({'present' if cache_path.exists() else 'absent'})"
    return (
        f"Settings file: {settings_path} ({'found' if settings.file_found else 'not found'})",
        f"AI: {ai.program.name} ({ai.program_source})",
        f"Address: {address}",
        f"Model: {model}",
        *key_lines,
        f"NVD key: {'not set' if key is None else f'found ({key.source})'}",
        f"Online AI allowed: {'yes' if agreed else 'no'} ({agreed_source})",
        "Optional AI layer: it explains each problem in simple words; the steps always come from "
        "the knowledge base. Off by default; no scan uses it without --ai local or --ai online.",
        f"{'Online' if ai.online else 'Local'} provider: {use}",
        f"Another AI: {PROVIDER}. On this computer: {', '.join(LOCAL_PROVIDERS)}. Online, only "
        f"with --ai online and {ONLINE}=yes: {', '.join(ONLINE_PROVIDERS)}.",
        f"Another model: --ai-model for one scan, or {MODEL} in the settings file or in the "
        f"environment.{download}",
        f"Cache of explanations: {cache}, valid {CACHE_TTL_SECONDS // 86_400} days; "
        "--no-ai-cache bypasses it.",
        f"Limits: {ai.time_limit:g} s per call, output of at most "
        f"{MAX_RAW_BYTES // 1024} KiB; after {stops}{FAILURE_LIMIT} consecutive errors, the "
        "provider is no longer called.",
        "Fallback: if the AI is unavailable or rejected, the report has the knowledge-base text "
        "without an explanation, with a warning, without changing the exit code.",
        f"This command sends no request: it checks {running}. To check them: patchwork ai test",
    )
