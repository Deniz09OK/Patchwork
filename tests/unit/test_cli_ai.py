"""Intégration CLI de l'IA locale : options, repli, cache, codes de sortie, ``ai status``.

Tout est simulé : le fournisseur (``patchwork.adapt.make_provider``) est remplacé par un double ou
par le vrai ``OllamaProvider`` sur transport factice. Aucun vrai Ollama, aucun réseau.
"""

import asyncio
import json
import re
import sqlite3
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from patchwork import cli
from patchwork.adapt import CACHE_WARNING
from patchwork.ai.ollama import DEFAULT_MODEL, OllamaProvider
from patchwork.ai.service import CACHE_TTL_SECONDS
from patchwork.ai.types import AIError, ProviderError
from patchwork.cli import app
from patchwork.cve.cache import SQLiteCache
from patchwork.models import HttpObservation, ReconObservation, Severity
from patchwork.recon.crawler import CrawlError, CrawlResult
from patchwork.report.model import FALLBACK_WARNINGS
from tests.unit.ai_helpers import raw
from tests.unit.test_ai_ollama import FakeTransport
from tests.unit.test_ai_service import ScriptedProvider
from tests.unit.test_cli_reports import NAMES, Scan, observation

runner = CliRunner()
BASE = ["scan", "https://lab.example", "--i-am-authorized"]
SECRET = "S3cr3t-server-text-9.9.9"
GOOD = raw(
    {
        "summary": "Mettre à jour le composant concerné.",
    }
)
EXPLANATION_HEADING = "In simple words (written by an AI, to be verified)"
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")  # séquences de couleur de rich


@pytest.fixture
def scan(monkeypatch, tmp_path) -> Scan:
    monkeypatch.chdir(tmp_path)
    return Scan(monkeypatch)


class Provider:
    """Remplace ``make_provider`` : note les modèles demandés, rend le double fourni."""

    def __init__(self, monkeypatch, provider) -> None:
        self.provider = provider
        self.models: list[str] = []

        def make(model: str, *program):
            self.models.append(model)
            return provider

        monkeypatch.setattr("patchwork.adapt.make_provider", make)


def raising(error: Exception):
    """Gestionnaire de transport factice qui lève ``error``."""

    def handler(request: httpx.Request) -> httpx.Response:
        raise error

    return handler


def forbid_provider(monkeypatch) -> None:
    def fail(model: str, *program):
        raise AssertionError("aucun fournisseur ne doit être créé sans --ai")

    monkeypatch.setattr("patchwork.adapt.make_provider", fail)


def run(*arguments: str, formats: tuple[str, ...] = ("json",), ai: bool = True):
    options = ["--check-cve"]
    for item in formats:
        options += ["--format", item]
    if ai:
        options += ["--ai", "local"]
    return runner.invoke(app, [*BASE, *options, *arguments])


def report(tmp_path: Path, index: int = 0) -> str:
    return (tmp_path / NAMES[index]).read_text(encoding="utf-8")


def document(tmp_path: Path) -> dict:
    return json.loads(report(tmp_path))


def remediations(data: dict) -> list[dict]:
    items = [item["remediation"] for item in data["components"] + data["findings"]]
    return items + [p["remediation"] for p in data["probes"]["results"] if p["remediation"]]


def kb_text(data: dict) -> list:
    """Le contenu de la base de chaque remédiation, sans ce que l'IA peut ajouter."""
    keys = ("title", "summary", "steps", "snippets", "fixed_in", "references", "caveats")
    return [{key: item[key] for key in keys} for item in remediations(data)]


# --- Sans option IA : rien ne change ---


def test_without_ai_nothing_changes_and_the_report_says_ai_was_not_requested(
    scan, tmp_path, monkeypatch
) -> None:
    forbid_provider(monkeypatch)

    result = run(ai=False)

    data = document(tmp_path)
    assert result.exit_code == 0
    assert data["schema_version"] == 5 and data["ai"]["status"] == "not_requested"
    assert {item["adaptation"]["status"] for item in remediations(data)} == {"not_requested"}
    assert "explanation" not in result.stderr and "explanation" not in result.stdout


def test_console_output_is_identical_with_and_without_ai_on_stdout(
    scan, tmp_path, monkeypatch
) -> None:
    Provider(monkeypatch, ScriptedProvider(GOOD))

    without = run(ai=False)
    with_ai = run("--force")

    assert without.stdout == with_ai.stdout  # la console de résultats ne change pas
    assert with_ai.exit_code == without.exit_code == 0


# --- Options : validation avant tout scan ---


@pytest.mark.parametrize(
    "arguments",
    [
        ["--ai-model", "autre:1b"],
        ["--no-ai-cache"],
        ["--ai-model", "autre:1b", "--no-ai-cache"],
    ],
)
def test_ai_options_without_ai_are_refused_before_any_scan(scan, arguments) -> None:
    result = runner.invoke(app, [*BASE, "--format", "json", *arguments])

    assert result.exit_code == 2
    assert "only make sense with --ai" in result.output
    assert scan.collect_calls == 0


def test_ai_without_a_report_format_is_refused_before_any_scan(scan, monkeypatch) -> None:
    forbid_provider(monkeypatch)

    result = runner.invoke(app, [*BASE, "--ai", "local"])

    assert result.exit_code == 2
    assert "--ai only makes sense with --format" in result.output
    assert scan.collect_calls == 0


@pytest.mark.parametrize("model", ["a b", "-x", "../x", "x-" * 51, "é"])
def test_an_invalid_model_name_is_refused_before_any_scan(scan, model) -> None:
    result = run("--ai-model", model)

    assert result.exit_code == 2
    assert "AI setting refused" in result.output and "Invalid Ollama model name." in result.output
    assert scan.collect_calls == 0


def test_the_name_of_a_service_is_not_a_value_of_the_option(scan) -> None:
    for remote in ("gemini", "openai", "remote"):
        result = runner.invoke(app, [*BASE, "--format", "json", "--ai", remote])
        assert result.exit_code == 2 and scan.collect_calls == 0
    assert "local" in runner.invoke(app, ["scan", "--help"]).output


def test_the_help_lists_the_ai_options_and_says_the_ai_is_off_by_default() -> None:
    output = runner.invoke(app, ["scan", "--help"]).output
    plain = re.sub(ANSI, "", output)  # couleurs forcées (FORCE_COLOR) : séquences ANSI ôtées
    flat = " ".join(re.sub(r"[│╭╮╰╯─]", " ", plain).split())  # cadre et retours à la ligne ôtés

    for option in ("--ai", "--ai-model", "--no-ai-cache"):
        assert option in flat
    assert "Optional, off by default" in flat and "loopback only" in flat
    assert "the exit code is unchanged" in flat
    assert f"then {DEFAULT_MODEL} for Ollama" in flat


# --- IA activée et réussie ---


def test_a_successful_adaptation_is_published_next_to_the_untouched_kb_text(
    scan, tmp_path, monkeypatch
) -> None:
    run(ai=False)
    plain = document(tmp_path)
    provider = ScriptedProvider(GOOD)
    asked = Provider(monkeypatch, provider)

    result = run("--force", formats=("json", "markdown", "html"))

    data = document(tmp_path)
    assert result.exit_code == 0
    assert asked.models == [DEFAULT_MODEL]
    assert data["ai"]["status"] == "completed" and data["ai"]["fallback"] == 0
    assert data["ai"]["provider"] == "scripted" and data["ai"]["model"] == DEFAULT_MODEL
    assert data["ai"]["adapted"] == data["ai"]["eligible"] >= 2
    assert kb_text(data) == kb_text(plain)  # le texte de la base est identique, mot pour mot
    assert report(tmp_path, 1).count(EXPLANATION_HEADING) == data["ai"]["adapted"]
    assert report(tmp_path, 2).count(EXPLANATION_HEADING) == data["ai"]["adapted"]
    assert "Local AI explanations requested" in result.stderr
    assert f"{data['ai']['adapted']} remediation(s) explained, 0 without" in result.stderr
    assert "adapt" not in result.output.lower()
    assert "Warning" not in result.stderr


def test_the_terminal_counts_each_place_of_the_report(scan, tmp_path, monkeypatch) -> None:
    # One entry of the base covers these two CVEs of jquery: the same text appears twice.
    scan.ratings = (
        ("CVE-2021-23017", 9.8, Severity.CRITICAL),
        ("CVE-2020-11022", 6.1, Severity.MEDIUM),
        ("CVE-2020-11023", 6.1, Severity.MEDIUM),
    )
    provider = ScriptedProvider(GOOD)
    Provider(monkeypatch, provider)

    result = run()

    data = document(tmp_path)
    published = [item["adaptation"]["status"] for item in remediations(data)].count("adapted")
    assert published == data["ai"]["adapted"] == len(provider.calls) + 1
    assert f"AI explanations: {published} remediation(s) explained, 0 without" in result.stderr


def test_the_model_option_is_passed_to_the_provider_and_the_report(
    scan, tmp_path, monkeypatch
) -> None:
    asked = Provider(monkeypatch, ScriptedProvider(GOOD))

    result = run("--ai-model", "qwen3.5:2b-q4_K_M")

    assert result.exit_code == 0
    assert asked.models == ["qwen3.5:2b-q4_K_M"]
    assert document(tmp_path)["ai"]["model"] == "qwen3.5:2b-q4_K_M"


def test_the_real_provider_on_a_fake_transport_adapts_without_any_network(
    scan, tmp_path, monkeypatch
) -> None:
    transport = FakeTransport(
        lambda request: httpx.Response(
            200,
            json={
                "model": DEFAULT_MODEL,
                "message": {"role": "assistant", "content": GOOD},
                "done_reason": "stop",
                "done": True,
            },
        )
    )
    Provider(monkeypatch, OllamaProvider(transport=transport))

    result = run()

    data = document(tmp_path)
    assert result.exit_code == 0 and data["ai"]["provider"] == "ollama"
    assert data["ai"]["status"] == "completed"
    assert {request.url.host for request in transport.requests} == {"127.0.0.1"}
    assert {request.url.path for request in transport.requests} == {"/api/chat"}


# --- Dégradation : avertissement, texte de la base, code de sortie inchangé ---

FAILURES = {
    "unavailable": lambda: ScriptedProvider(ProviderError("Ollama returned an invalid response.")),
    "rejected": lambda: ScriptedProvider("pas du JSON " + SECRET),
    "hostile_text": lambda: ScriptedProvider(
        raw({"summary": f"La version {SECRET} corrige le défaut."})
    ),
    "other_ai_error": lambda: ScriptedProvider(AIError(SECRET)),
    "timeout": lambda: OllamaProvider(transport=FakeTransport(raising(httpx.ReadTimeout(SECRET)))),
    "connection_refused": lambda: OllamaProvider(
        transport=FakeTransport(raising(httpx.ConnectError(SECRET)))
    ),
    "server_error": lambda: OllamaProvider(
        transport=FakeTransport(lambda request: httpx.Response(500, json={"error": SECRET}))
    ),
}
EXPECTED_REASON = {
    "unavailable": "unavailable",
    "rejected": "rejected",
    "hostile_text": "rejected",
    "other_ai_error": "error",
    "timeout": "unavailable",
    "connection_refused": "unavailable",
    "server_error": "unavailable",
}


@pytest.mark.parametrize("label", list(FAILURES))
def test_a_failing_ai_keeps_the_kb_text_warns_and_never_changes_the_exit_code(
    scan, tmp_path, monkeypatch, label: str
) -> None:
    run(ai=False)
    plain = document(tmp_path)
    Provider(monkeypatch, FAILURES[label]())

    result = run("--force", formats=("json", "markdown", "html"))

    data = document(tmp_path)
    reason = EXPECTED_REASON[label]
    assert result.exit_code == 0
    assert data["ai"]["status"] == "partial" and data["ai"]["adapted"] == 0
    assert data["ai"]["warnings"] == [FALLBACK_WARNINGS[reason]]
    assert kb_text(data) == kb_text(plain)
    assert f"Warning: {FALLBACK_WARNINGS[reason]}" in result.stderr
    for text in (
        result.stdout,
        result.stderr,
        report(tmp_path),
        report(tmp_path, 1),
        report(tmp_path, 2),
    ):
        assert SECRET not in text and "9.9.9" not in text and "Traceback" not in text
    assert EXPLANATION_HEADING not in report(tmp_path, 1)
    assert "No explanation by the AI" in report(tmp_path, 1)


def test_the_provider_is_given_up_after_two_consecutive_errors(scan, tmp_path, monkeypatch) -> None:
    scan.ratings = (
        ("CVE-2021-23017", 9.8, Severity.CRITICAL),
        ("CVE-2020-11022", 6.1, Severity.MEDIUM),
        ("CVE-2018-7600", 9.8, Severity.CRITICAL),
    )
    provider = ScriptedProvider(ProviderError("x"))
    Provider(monkeypatch, provider)

    result = run()

    assert result.exit_code == 0
    assert len(provider.calls) == 2  # puis plus aucun appel pour le reste du scan
    ai = document(tmp_path)["ai"]
    assert ai["fallback"] == ai["eligible"] and ai["eligible"] >= 3


@pytest.mark.parametrize(
    ("extra", "crawl", "expected"),
    [
        ((), None, 0),
        (("--fail-on", "critical"), None, 1),
        (("--fail-on", "low"), None, 1),
        (
            (),
            CrawlResult((observation(),), (CrawlError("https://lab.example/b", "x", fatal=True),)),
            3,
        ),
        (
            ("--fail-on", "low"),
            CrawlResult((observation(),), (CrawlError("https://lab.example/b", "x", fatal=True),)),
            3,
        ),
    ],
    ids=["0", "1-critical", "1-low", "3", "3-over-1"],
)
@pytest.mark.parametrize("label", ["unavailable", "rejected", "success"])
def test_exit_codes_are_the_same_with_and_without_ai_whatever_the_ai_does(
    scan, monkeypatch, extra, crawl, expected, label: str
) -> None:
    if crawl is not None:
        scan.crawl = crawl
    plain = run(*extra, ai=False)
    provider = ScriptedProvider(GOOD) if label == "success" else FAILURES[label]()
    Provider(monkeypatch, provider)

    with_ai = run("--force", *extra)

    assert plain.exit_code == with_ai.exit_code == expected


def test_usage_errors_keep_code_2_with_ai(scan, monkeypatch) -> None:
    Provider(monkeypatch, ScriptedProvider(GOOD))

    for arguments in (["--fail-on", "low"], ["--allow-stale-cache"]):
        result = runner.invoke(app, [*BASE, "--format", "json", "--ai", "local", *arguments])
        assert result.exit_code == 2


# --- Cache ---


def test_the_cache_serves_the_second_run_without_calling_the_provider(
    scan, tmp_path, monkeypatch
) -> None:
    provider = ScriptedProvider(GOOD)
    Provider(monkeypatch, provider)

    first = run()
    calls_after_first = len(provider.calls)
    second = run("--force")

    data = document(tmp_path)
    assert first.exit_code == second.exit_code == 0
    assert calls_after_first >= 1 and len(provider.calls) == calls_after_first
    assert {
        item["adaptation"]["from_cache"]
        for item in remediations(data)
        if item["adaptation"]["status"] == "adapted"
    } == {True}
    assert data["ai"]["status"] == "completed"


def test_no_ai_cache_neither_reads_nor_writes_the_cache(scan, tmp_path, monkeypatch) -> None:
    provider = ScriptedProvider(GOOD)
    Provider(monkeypatch, provider)
    cache_path = Path(cli.CACHE_PATH)

    first = run("--no-ai-cache")
    calls_after_first = len(provider.calls)
    second = run("--no-ai-cache", "--force")

    assert first.exit_code == second.exit_code == 0
    assert len(provider.calls) == 2 * calls_after_first  # rien n'a été relu
    assert not cache_path.exists()  # le cache n'a même pas été créé
    assert {
        item["adaptation"]["from_cache"]
        for item in remediations(document(tmp_path))
        if item["adaptation"]["status"] == "adapted"
    } == {False}


def test_the_cache_key_depends_on_the_model(scan, monkeypatch) -> None:
    provider = ScriptedProvider(GOOD)
    Provider(monkeypatch, provider)

    run("--ai-model", "modele-a:1b")
    calls = len(provider.calls)
    run("--ai-model", "modele-b:1b", "--force")

    assert len(provider.calls) == 2 * calls  # un autre modèle ne réutilise pas les textes


class Stats:
    def __init__(self) -> None:
        self.calls = 0


def break_cache(monkeypatch, method: str, error: BaseException) -> Stats:
    stats = Stats()

    def failing(self, *args, **kwargs):
        stats.calls += 1
        raise error

    monkeypatch.setattr(SQLiteCache, method, failing)
    return stats


@pytest.mark.parametrize(
    ("method", "error"),
    [
        ("get", sqlite3.OperationalError("database is locked")),
        ("set", sqlite3.OperationalError("database or disk is full")),
        ("get", sqlite3.DatabaseError("file is not a database")),
        ("set", PermissionError("Permission denied: " + SECRET)),
        ("get", OSError("Input/output error " + SECRET)),
    ],
)
def test_a_storage_failure_of_the_cache_warns_and_the_scan_goes_on(
    scan, tmp_path, monkeypatch, method: str, error: BaseException
) -> None:
    provider = ScriptedProvider(GOOD)
    Provider(monkeypatch, provider)
    stats = break_cache(monkeypatch, method, error)

    result = run(formats=("json", "markdown"))

    data = document(tmp_path)
    assert result.exit_code == 0
    assert result.stderr.count(f"Warning: {CACHE_WARNING}") == 1
    assert stats.calls == 1  # après la première panne, le cache n'est plus touché
    assert data["ai"]["status"] == "completed" and data["ai"]["fallback"] == 0
    assert len(provider.calls) >= 1
    for text in (result.stdout, result.stderr, report(tmp_path), report(tmp_path, 1)):
        assert SECRET not in text and "locked" not in text and "disk is full" not in text


def test_a_cache_that_cannot_be_opened_warns_and_the_scan_goes_on(
    scan, tmp_path, monkeypatch
) -> None:
    blocker = tmp_path / "pas-un-dossier"
    blocker.write_text("fichier", encoding="utf-8")
    monkeypatch.setattr("patchwork.cli.CACHE_PATH", blocker / "cache.sqlite3")
    Provider(monkeypatch, ScriptedProvider(GOOD))

    result = run()

    assert result.exit_code == 0
    assert result.stderr.count(f"Warning: {CACHE_WARNING}") == 1
    assert document(tmp_path)["ai"]["status"] == "completed"


def test_a_storage_failure_is_not_reported_when_the_cache_is_bypassed(scan, monkeypatch) -> None:
    Provider(monkeypatch, ScriptedProvider(GOOD))
    stats = break_cache(monkeypatch, "get", sqlite3.OperationalError("database is locked"))

    result = run("--no-ai-cache")

    assert result.exit_code == 0 and stats.calls == 0
    assert CACHE_WARNING not in result.stderr


@pytest.mark.parametrize("method", ["get", "set"])
def test_unexpected_cache_errors_are_not_swallowed(scan, monkeypatch, method: str) -> None:
    Provider(monkeypatch, ScriptedProvider(GOOD))
    break_cache(monkeypatch, method, RuntimeError("bug"))

    result = run()

    assert isinstance(result.exception, RuntimeError)
    assert result.exit_code != 0


@pytest.mark.parametrize("error", [RuntimeError("bug"), ValueError("bug"), KeyError("bug")])
def test_unexpected_provider_errors_are_not_swallowed(scan, monkeypatch, error) -> None:
    Provider(monkeypatch, ScriptedProvider(error))

    result = run()

    assert type(result.exception) is type(error)
    assert result.exit_code != 0


def test_cancellation_is_not_swallowed(scan, monkeypatch) -> None:
    Provider(monkeypatch, ScriptedProvider(asyncio.CancelledError()))

    with pytest.raises(asyncio.CancelledError):
        run()


def test_the_default_cache_validity_is_thirty_days() -> None:
    assert CACHE_TTL_SECONDS == 30 * 24 * 60 * 60


# --- Rapport cohérent et rien de plus que le périmètre ---


def test_the_report_statuses_are_consistent_with_the_console(scan, tmp_path, monkeypatch) -> None:
    Provider(monkeypatch, ScriptedProvider(GOOD, ProviderError("x")))

    result = run()

    data = document(tmp_path)
    ai = data["ai"]
    items = remediations(data)
    adapted = [item for item in items if item["adaptation"]["status"] == "adapted"]
    fallback = [item for item in items if item["adaptation"]["status"] == "fallback"]
    assert (ai["adapted"], ai["fallback"]) == (len(adapted), len(fallback))
    assert ai["eligible"] == len(adapted) + len(fallback)
    assert all(item["source"] == "kb+ai" for item in adapted)
    assert all(item["source"] == "kb" for item in fallback)
    assert f"{len(adapted)} remediation(s) explained, {len(fallback)} without" in result.stderr
    assert adapted and fallback  # un rapport mixte : les deux statuts coexistent


def test_a_scan_without_any_component_calls_no_provider_and_reports_zero_adaptations(
    scan, tmp_path, monkeypatch
) -> None:
    provider = ScriptedProvider(GOOD)
    Provider(monkeypatch, provider)
    scan.crawl = CrawlResult(
        (ReconObservation(HttpObservation("https://lab.example/", 200, (), b"", (), None), ()),)
    )

    result = runner.invoke(app, [*BASE, "--format", "json", "--ai", "local"])

    ai = document(tmp_path)["ai"]
    assert result.exit_code == 0 and provider.calls == []
    assert (ai["status"], ai["eligible"], ai["adapted"], ai["fallback"]) == ("completed", 0, 0, 0)
    assert "0 remediation(s) explained, 0 without" in result.stderr


# --- patchwork ai status ---


def test_ai_status_describes_the_layer_without_sending_any_request(monkeypatch) -> None:
    forbid_provider(monkeypatch)

    def no_network(*args, **kwargs):
        raise AssertionError("aucune requête")

    monkeypatch.setattr(httpx.AsyncClient, "send", no_network)
    monkeypatch.setattr(httpx.Client, "send", no_network)

    result = runner.invoke(app, ["ai", "status"])

    assert result.exit_code == 0
    for expected in (
        "Off by default",
        "explains each problem in simple words",
        "--ai local",
        "loopback address",
        DEFAULT_MODEL,
        "never downloads",
        "30 days",
        "--no-ai-cache",
        "180 s",
        "8 KiB",
        "after one answer that is too late or 2 consecutive errors",
        "has the knowledge-base text without an explanation",
        "Online AI allowed: no (default)",
        "sends no request",
    ):
        assert expected in result.stdout, expected


def test_ai_status_reports_whether_the_cache_file_exists(monkeypatch, tmp_path) -> None:
    path = tmp_path / "cache.sqlite3"
    monkeypatch.setattr("patchwork.cli.CACHE_PATH", path)

    assert "(absent)" in runner.invoke(app, ["ai", "status"]).stdout
    path.write_bytes(b"")
    assert "(present)" in runner.invoke(app, ["ai", "status"]).stdout


def test_the_ai_group_shows_its_help_without_arguments() -> None:
    result = runner.invoke(app, ["ai"])

    assert "status" in result.output
