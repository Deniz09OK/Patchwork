"""Masquage, journaux, erreurs, fournisseur désactivé, isolation du réseau, base réelle."""

import ast
import asyncio
import inspect
import logging
import socket
from datetime import date
from pathlib import Path

import httpx
import pytest

import patchwork.ai
from patchwork.ai.prompt import build_prompt
from patchwork.ai.provider import AIProvider, DisabledProvider
from patchwork.ai.redact import LOGGER, MASK, RedactingFilter, redact
from patchwork.ai.types import (
    AdaptationRequest,
    AIDisabledError,
    AIError,
    OutputRejectedError,
    Rejection,
    UnsafeInputError,
)
from patchwork.ai.validate import validate_output
from patchwork.remediation.schema import ComponentEntry, CVEEntry
from patchwork.remediation.validate import validate_knowledge_base
from patchwork.report import sanitize
from tests.unit.ai_helpers import REQUEST

ROOT = Path(patchwork.ai.__file__).parent
KNOWLEDGE = Path(__file__).parent.parent.parent / "knowledge"
TOKEN = "Pr1v4t3-T0k3n-" + "Q" * 29
FULL_HASH = "0123456789abcdef" * 4


# --- Masquage ---


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("Cookie: PHPSESSID=abc123; theme=dark", "abc123"),
        ("Set-Cookie: session=SECRETVALUE; HttpOnly", "SECRETVALUE"),
        ("Authorization: Bearer abcdefghijklmnop", "abcdefghijklmnop"),
        ("authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("X-API-Key: k-123456789", "k-123456789"),
        ("appel avec token=abc123def", "abc123def"),
        ("password: hunter2 ensuite", "hunter2"),
        ("api_key=ABCDEF", "ABCDEF"),
        ("client_secret = topsecret", "topsecret"),
        ("https://user:pass@host.example/x?token=abc&b=2#frag", "pass"),
        ("https://host.example/path?sessionid=zzz", "sessionid=zzz"),
        (f"jeton de propriété {TOKEN}", TOKEN),
        (f"empreinte {FULL_HASH}", FULL_HASH),
        ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghij", "eyJhbGciOiJIUzI1NiJ9"),
        ("clé sk-abcdefghijklmnopqrstuvwxyz", "sk-abcdefghijklmnopqrstuvwxyz"),
        ("clé ghp_abcdefghijklmnopqrstuvwxyz0123", "ghp_abcdefghijklmnopqrstuvwxyz0123"),
        ("clé AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"),
        ("clé AIzaSyABCDEFGHIJKLMNOPQRSTUVWXYZ012", "AIzaSyABCDEFGHIJKLMNOPQRSTUVWXYZ012"),
    ],
)
def test_secrets_are_masked(text: str, secret: str) -> None:
    masked = redact(text)

    assert secret not in masked
    assert redact(masked) == masked  # idempotent


def test_urls_keep_scheme_host_and_path_but_lose_credentials_query_and_fragment() -> None:
    assert redact("voir https://user:pw@example.com/a/b?x=1#f ici") == (
        "voir https://example.com/a/b ici"
    )


@pytest.mark.parametrize(
    "text",
    ["Mettre à jour Apache vers 2.4.51.", "CVE-2021-41773 corrigée en 2.4.51", "texte sans secret"],
)
def test_ordinary_text_is_left_untouched(text: str) -> None:
    assert redact(text) == text


def test_the_mask_marker_is_stable() -> None:
    assert MASK == "[masked]" and redact("token=abc") == f"token={MASK}"
    assert MASK == sanitize.MASK


@pytest.mark.parametrize(
    "text",
    [
        MASK,
        f"token={MASK}",
        f"Authorization: Bearer {MASK}",
        f"Cookie: {MASK}",
        f"password={MASK} api_key={MASK}",
        f"{MASK}{MASK}",
        f"https://example.com/a {MASK}",
    ],
)
def test_the_mask_is_never_masked_again(text: str) -> None:
    once = redact(text)

    assert redact(once) == once and MASK in once


# --- Journaux et erreurs ---


def test_logs_are_masked_before_reaching_any_handler(caplog) -> None:
    caplog.set_level(logging.DEBUG, logger="patchwork.ai")

    LOGGER.warning("échec avec token=%s et cookie: %s", TOKEN, "PHPSESSID=abc123")
    LOGGER.error("clé %s", "sk-abcdefghijklmnopqrstuvwxyz")

    assert TOKEN not in caplog.text and "abc123" not in caplog.text
    assert "sk-abcdefghijklmnopqrstuvwxyz" not in caplog.text
    assert MASK in caplog.text
    assert any(isinstance(item, RedactingFilter) for item in LOGGER.filters)


def test_exceptions_never_carry_the_data_they_were_built_from() -> None:
    marker = f"token={TOKEN}"
    errors: list[AIError] = []
    for build in (
        lambda: AdaptationRequest.create(
            component="apache",
            version="2.4.49",
            entry_id="x",
            title=marker,
            summary=marker,
            steps=[marker, "ok"],
        ),
        lambda: AdaptationRequest.create(
            component=marker, version=None, entry_id="x", title="t", summary="s", steps=["e"]
        ),
        lambda: AdaptationRequest.create(
            component="apache", version=marker, entry_id="x", title="t", summary="s", steps=["e"]
        ),
    ):
        try:
            build_prompt(build())
        except UnsafeInputError as error:
            errors.append(error)
    with pytest.raises(OutputRejectedError) as rejected:
        validate_output('{"summary": "Version 9.9.9 et ' + TOKEN + '"}', REQUEST)
    errors.append(rejected.value)

    assert len(errors) == 4
    for error in errors:
        assert TOKEN not in str(error) and TOKEN not in repr(error) and TOKEN not in str(error.args)


def test_every_rejection_has_a_generic_label_without_content() -> None:
    for reason in Rejection:
        message = str(OutputRejectedError(reason))
        assert message.startswith("AI output rejected: ") and message.endswith(".")
        assert len(message) < 90


# --- Fournisseur désactivé ---


def test_the_disabled_provider_refuses_without_any_network_call(monkeypatch) -> None:
    def forbidden(*args, **kwargs):
        raise AssertionError("aucun appel réseau n'est permis")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", forbidden)

    provider = DisabledProvider()
    prompt = build_prompt(REQUEST)

    with pytest.raises(AIDisabledError, match="AI is disabled"):
        asyncio.run(provider.generate(prompt, max_output_bytes=4096, timeout_seconds=1.0))
    assert provider.name == "disabled" and provider.kind == "disabled"


def test_the_disabled_provider_satisfies_the_provider_contract() -> None:
    provider: AIProvider = DisabledProvider()

    assert provider.kind in {"disabled", "local", "remote"} and provider.name
    assert inspect.iscoroutinefunction(provider.generate)


# --- Isolation : aucune capacité réseau dans ce paquet ---

NETWORK = {
    "httpx", "socket", "ssl", "asyncio", "urllib", "http", "requests", "aiohttp", "subprocess",
    "selectors", "ftplib", "smtplib", "sqlite3", "pathlib", "os", "shutil", "tempfile", "io",
}  # fmt: skip


def imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


# Closed list: loopback.py and online.py are the only modules that open a connection, and only
# online.py can leave this computer (test_ai_connectors.py, test_ai_online.py). exchange.py uses the
# connection that it receives, and the two connectors only name its type.
NETWORK_MODULES = ["exchange.py", "loopback.py", "ollama.py", "online.py", "openai_format.py"]


@pytest.mark.parametrize(
    "path",
    [path for path in sorted(ROOT.glob("*.py")) if path.name not in NETWORK_MODULES],
    ids=lambda path: path.name,
)
def test_the_ai_foundations_import_no_network_file_or_cache_module(path: Path) -> None:
    modules = imports(path)

    assert {name.split(".")[0] for name in modules} & NETWORK == set()
    internal = {name for name in modules if name.startswith("patchwork")}
    assert all(name.startswith(("patchwork.ai", "patchwork.models")) for name in internal)


def test_only_the_loopback_modules_may_reach_the_network() -> None:
    with_network = [
        path.name
        for path in sorted(ROOT.glob("*.py"))
        if {"httpx", "socket"} & {name.split(".")[0] for name in imports(path)}
    ]

    assert with_network == NETWORK_MODULES


def test_only_the_report_builder_and_the_cli_adapter_import_the_ai_package() -> None:
    package = ROOT.parent
    importers = []
    for path in sorted(package.rglob("*.py")):
        if ROOT in path.parents:
            continue
        if any(name.startswith("patchwork.ai") for name in imports(path)):
            importers.append(path.relative_to(package).as_posix())

    # La construction du rapport (schéma v3) lit des résultats du service d'adaptation, et
    # adapt.py (orchestration côté CLI) les produit ; cli.py n'importe jamais le paquet lui-même
    # (voir test_report_v3.py et test_cli_ai.py).
    assert importers == ["adapt.py", "check_ai.py", "report/build.py"]


# --- Base réelle : aucune entrée n'est refusée à tort ---


def test_every_real_cve_and_component_entry_builds_a_prompt() -> None:
    result = validate_knowledge_base(KNOWLEDGE, today=date(2026, 12, 28))
    assert result.errors == ()
    built = 0
    for item in result.entries:
        entry = item.entry
        if isinstance(entry, CVEEntry):
            component = entry.fixed_in[0].component if entry.fixed_in else "apache"
            fixed = tuple(sorted({fixed.version for fixed in entry.fixed_in}))
        elif isinstance(entry, ComponentEntry):
            component, fixed = entry.component, (entry.fixed_in,)
        else:
            continue
        request = AdaptationRequest.create(
            component=component,
            version="1.0.0",
            entry_id=entry.id,
            title=entry.title,
            summary=entry.summary,
            steps=entry.steps,
            fixed_in=fixed,
        )
        prompt = build_prompt(request)
        assert request.entry_id in prompt.user
        built += 1
    assert built == 10  # cinq CVE et cinq règles de composant
