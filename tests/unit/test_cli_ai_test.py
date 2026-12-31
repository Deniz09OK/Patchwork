"""``patchwork ai test``, and the choice of the AI in a scan, on a fake server of this computer."""

import json

import pytest
from typer.testing import CliRunner

from patchwork import check_ai, cli
from patchwork.ai import provider
from patchwork.ai.ollama import DEFAULT_MODEL
from patchwork.ai.programs import OLLAMA, PROGRAMS
from patchwork.cli import app
from patchwork.models import Severity
from patchwork.settings import LOCAL_PROVIDERS, ONLINE_PROVIDERS, URL
from tests.fakes import FakeAIServer
from tests.unit.test_ai_connectors import answer
from tests.unit.test_cli_ai import GOOD, document, forbid_provider, scan
from tests.unit.test_cli_ai import run as scan_with_ai
from tests.unit.test_cli_reports import NAMES
from tests.unit.test_cli_settings import one_line, write

__all__ = ["scan"]  # a fixture

runner = CliRunner()
MODEL = "model:1b"
SECRET = "S3cr3t-server-text"
KEPT = "A scan would show the text of the knowledge base, without an explanation."
RESULT = "To use it, add this to a scan: --ai local --format html"


@pytest.fixture(params=PROGRAMS.values(), ids=PROGRAMS)
def program(request):
    return request.param


def models(*names: object) -> tuple[int, object, dict]:
    return 200, {"object": "list", "data": [{"id": name} for name in names]}, {}


def check(program, *answers, model: str = MODEL, delay: float = 0, options: tuple[str, ...] = ()):
    """Runs the command with a settings file that names a fake server."""
    with FakeAIServer(*answers, delay=delay) as server:
        write(
            f"PATCHWORK_AI_PROVIDER={program.name}\nPATCHWORK_AI_MODEL={model}\n"
            f"PATCHWORK_AI_URL={server.url}\n"
        )
        result = runner.invoke(app, ["ai", "test", *options])
    assert SECRET not in result.output
    return result, server


def chat_line(program) -> str:
    return "POST /api/chat" if program is OLLAMA else f"POST {program.path}/chat/completions"


def list_line(program) -> str:
    return f"GET {program.path or '/v1'}/models"


# --- It works ---


def test_an_ai_that_works(program) -> None:
    result, server = check(program, (200, answer(program, GOOD), {}))

    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines() == [
        f"AI: {program.label}",
        f"Address: {server.url}{program.path}",
        f"Model: {MODEL}",
        "It works: an explanation that passes the checks, in 1 second(s).",
        RESULT,
    ]
    assert result.stderr == "Waiting for its answer, 180 seconds at most.\n"
    assert server.lines == [chat_line(program)]
    assert not cli.CACHE_PATH.exists()


def test_the_example_is_the_one_of_a_scan(scan, tmp_path) -> None:
    program = PROGRAMS["lmstudio"]
    _, checked = check(program, (200, answer(program, GOOD), {}))
    with FakeAIServer((200, answer(program, GOOD), {})) as server:
        write(f"PATCHWORK_AI_PROVIDER=lmstudio\nPATCHWORK_AI_MODEL={MODEL}\n{URL}={server.url}\n")
        result = scan_with_ai()

    body = json.loads(checked.requests[0][3])
    scanned = json.loads(server.requests[0][3])
    assert result.exit_code == 0 and set(server.lines) == {chat_line(program)}
    assert '"nginx"' in body["messages"][1]["content"] and "1.18.0" in str(body)
    assert body["messages"][0] == scanned["messages"][0]
    assert {**body, "messages": 0} == {**scanned, "messages": 0}


# --- The model is missing ---


def test_the_names_are_shown_when_no_model_is_chosen(program) -> None:
    if program is OLLAMA:
        pytest.skip("Ollama has a default model")
    result, server = check(program, models("b:1b", "a"), model="")

    assert result.exit_code == 2
    assert result.stdout.splitlines()[-1] == "Model: not set"
    assert result.stderr.splitlines() == [
        "No model is chosen.",
        f"Models of {program.label}:",
        "  b:1b",
        "  a",
        f"Write one of these names in PATCHWORK_AI_MODEL, in {cli.SETTINGS_PATH}.",
    ]
    assert server.lines == [list_line(program)]


@pytest.mark.parametrize("status", [400, 404, 422])
def test_the_names_are_shown_when_the_server_does_not_have_the_model(program, status) -> None:
    refused = (status, {"error": SECRET}, {})
    tries = 1 if program is OLLAMA or status == 404 else 2

    result, server = check(program, *[refused] * tries, models("other:1b"))

    lines = result.stderr.splitlines()
    assert result.exit_code == 2
    assert lines[1:4] == [
        f"{program.label} does not have this model.",
        f"Models of {program.label}:",
        "  other:1b",
    ]
    assert (f"To install the model of your choice: ollama pull {MODEL}" in lines) is (
        program is OLLAMA
    )
    assert server.lines == [chat_line(program)] * tries + [list_line(program)]


def test_only_the_names_that_a_scan_accepts_are_shown() -> None:
    names = [f"m{number}" for number in range(25)]
    bad = [SECRET + "\x1b[31m", "a b", "/home/x.gguf", "gemma4:cloud", ""]

    result, _ = check(PROGRAMS["vllm"], models(*bad, *names), model="")

    lines = result.stderr.splitlines()
    assert lines[2:22] == [f"  m{number}" for number in range(20)]
    assert lines[22] == "  and 10 other(s)" and "cloud" not in result.output


@pytest.mark.parametrize(
    ("found", "expected"),
    [
        ((), "vLLM has no model yet: add one first."),
        (("a b",), "Its 1 model(s) have a name that Patchwork does not accept."),
    ],
)
def test_a_server_without_a_usable_name(found, expected) -> None:
    result, _ = check(PROGRAMS["vllm"], models(*found), model="")

    assert result.exit_code == 2 and result.stderr.splitlines()[-1] == expected


def test_a_server_that_does_not_give_the_names() -> None:
    result, _ = check(PROGRAMS["other"], (500, {"error": SECRET}, {}), model="")

    assert result.exit_code == 2
    assert "Other program did not give the names of its models." in result.stderr


@pytest.mark.parametrize(
    ("chosen", "installed", "code"),
    [
        ("llama3.2", "llama3.2:latest", 3),
        ("Llama3.2:latest", "llama3.2:latest", 3),
        ("llama3.2", "llama3.2:3b", 2),
        ("hf.co/a/b", "hf.co/a/b:latest", 3),
    ],
)
def test_ollama_adds_latest_to_a_name(chosen, installed, code) -> None:
    result, _ = check(OLLAMA, (404, {}, {}), models(installed), model=chosen)

    assert result.exit_code == code  # 3: the model is there, the refusal has another cause


def test_the_default_model_of_ollama_can_be_missing() -> None:
    result, _ = check(OLLAMA, (404, {}, {}), models(), model="")

    assert result.exit_code == 2
    assert result.stderr.splitlines()[-1].endswith(f"ollama pull {DEFAULT_MODEL}")


def test_the_place_of_the_setting_is_the_one_that_counts(monkeypatch) -> None:
    program = PROGRAMS["lmstudio"]
    monkeypatch.setenv("PATCHWORK_AI_MODEL", "environment:1b")
    from_environment, _ = check(program, (404, {}, {}), models("a"))
    monkeypatch.delenv("PATCHWORK_AI_MODEL")
    cli.SETTINGS_PATH.unlink()
    monkeypatch.setenv("PATCHWORK_AI_PROVIDER", "lmstudio")
    with FakeAIServer(models("a")) as server:
        monkeypatch.setenv("PATCHWORK_AI_URL", server.url)
        without_file = runner.invoke(app, ["ai", "test"])

    assert "in the environment variable PATCHWORK_AI_MODEL." in from_environment.stderr
    assert f"in {cli.SETTINGS_PATH} (to create it: patchwork ai setup)." in without_file.stderr


# --- The model of the option ---


def test_the_model_of_the_option_is_the_one_that_is_tried(program, monkeypatch) -> None:
    monkeypatch.setenv("PATCHWORK_AI_MODEL", "environment:1b")
    result, server = check(
        program, (200, answer(program, GOOD), {}), options=("--ai-model", "option:2b")
    )

    assert result.exit_code == 0, result.output
    assert json.loads(server.requests[0][3])["model"] == "option:2b"
    assert result.stdout.splitlines()[2] == "Model: option:2b"
    assert result.stdout.splitlines()[-1] == (
        "To use it, add this to a scan: --ai local --ai-model option:2b --format html"
    )


def test_the_advice_is_about_the_option_when_it_is_used(program) -> None:
    result, _ = check(program, (404, {}, {}), models("a:1b"), options=("--ai-model", "option:2b"))

    assert result.exit_code == 2
    assert "Give one of these names to --ai-model." in result.stderr
    assert "PATCHWORK_AI_MODEL" not in result.stderr
    assert str(cli.SETTINGS_PATH) not in result.stderr
    assert ("ollama pull option:2b" in result.stderr) is (program is OLLAMA)


@pytest.mark.parametrize("model", ["", "a b", "/x", "-x", "x:cloud", "sk-" + "a1B2" * 12])
def test_a_refused_model_name_is_never_tried_nor_displayed(scan, program, model) -> None:
    result, server = check(program, options=("--ai-model", model))
    scanned = scan_with_ai("--ai-model", model)

    assert result.exit_code == scanned.exit_code == 2
    assert server.requests == [] and result.stdout == "" and scan.collect_calls == 0
    assert result.stderr == scanned.stderr  # same rules, same words as in a scan
    assert result.stderr.startswith("AI setting refused: ")
    assert model == "" or model not in result.output


@pytest.mark.parametrize(
    ("model", "written"), [("option:2b", "option:2b"), ("q@k", '"q@k"'), ("~a/b", '"~a/b"')]
)
def test_the_hint_of_a_scan_names_the_model_of_the_option(scan, program, model, written) -> None:
    with FakeAIServer((500, {}, {})) as server:
        write(f"PATCHWORK_AI_PROVIDER={program.name}\n{URL}={server.url}")
        result = scan_with_ai("--ai-model", model)

    hints = [line for line in result.stderr.splitlines() if HINT in line]
    assert result.exit_code == 0 and hints == [f"{HINT} --ai-model {written}"]


# --- It fails ---


@pytest.mark.parametrize("model", [MODEL, ""])
def test_a_server_that_is_stopped(program, model) -> None:
    with FakeAIServer(models()) as server:
        pass
    write(f"PATCHWORK_AI_PROVIDER={program.name}\nPATCHWORK_AI_MODEL={model}\n{URL}={server.url}\n")

    result = runner.invoke(app, ["ai", "test"])

    assert result.exit_code == 3
    assert result.stderr.splitlines()[-3:] == [
        f"{program.label} does not answer at {server.url}{program.path}.",
        f"To start it: {program.start}.",
        f"If its address is different, write it in PATCHWORK_AI_URL, in {cli.SETTINGS_PATH}.",
    ]


@pytest.mark.parametrize("model", [MODEL, "x:2b"])
def test_a_slow_answer_works_with_a_warning(program, monkeypatch, model) -> None:
    times = iter([0.0, 174.2])
    monkeypatch.setattr(check_ai, "perf_counter", lambda: next(times))

    result, _ = check(program, (200, answer(program, GOOD), {}), model=model)

    assert result.exit_code == 0
    assert result.stdout.splitlines()[-3:] == [
        "It works: an explanation that passes the checks, in 174 second(s).",
        "The first answer is the slowest, because the model is loading. If the next ones are as "
        "slow, a scan can take several minutes: a smaller model would be faster.",
        RESULT,
    ]


@pytest.mark.parametrize(("seconds", "warned"), [(60.0, False), (60.01, True)])
def test_the_warning_starts_after_one_minute(monkeypatch, seconds, warned) -> None:
    times = iter([0.0, seconds])
    monkeypatch.setattr(check_ai, "perf_counter", lambda: next(times))

    result, _ = check(OLLAMA, (200, answer(OLLAMA, GOOD), {}))

    assert result.exit_code == 0 and ("a smaller model" in result.stdout) is warned


def test_a_model_that_thinks_for_too_long(program) -> None:
    result, _ = check(program, (200, answer(program, "{", truncated=True), {}))

    assert result.exit_code == 3
    assert "This model thinks for too long: choose another one." in result.stderr


def test_no_answer_at_all(program, monkeypatch) -> None:
    monkeypatch.setattr(provider, "LOCAL_TIMEOUT_SECONDS", 0.1)

    result, _ = check(program, (200, answer(program, GOOD), {}), delay=0.5)

    assert result.exit_code == 3 and "Run this command again" in result.stderr
    assert f"No answer after 0.1 seconds. {KEPT}" in result.stderr


def test_a_text_that_the_checks_refuse(program) -> None:
    text = json.dumps({"summary": f"Run {SECRET} curl http://evil"})

    result, _ = check(program, (200, answer(program, text), {}))

    assert result.exit_code == 3
    assert "its explanation was refused. AI output rejected: " in result.stderr
    assert KEPT in result.stderr


@pytest.mark.parametrize("model", [MODEL, "x:2b"])
@pytest.mark.parametrize("status", [401, 403])
def test_a_server_that_asks_for_a_key(program, status, model) -> None:
    result, _ = check(program, (status, {"error": SECRET}, {}), model=model)

    assert result.exit_code == 3 and "it asks for a key" in result.stderr


@pytest.mark.parametrize(
    ("answers", "expected"),
    [
        ([(500, {}, {})], "answered HTTP 500."),
        ([(200, {}, {})], "returned an invalid response."),
        ([(404, {}, {})], "If the address is wrong, write the right one in PATCHWORK_AI_URL"),
        ([(400, {}, {}), (400, {}, {}), models(MODEL)], "answered HTTP 400."),
    ],
)
def test_another_failure_is_said_with_a_fixed_message(answers, expected) -> None:
    result, _ = check(PROGRAMS["docker"], *answers)

    assert result.exit_code == 3 and expected in result.stderr


# --- Settings refused before any request, by the check and by a scan ---

EXAMPLE = "Example: http://127.0.0.1:8080/v1."


def both(*options: str):
    """The check, then a scan with the same settings."""
    return runner.invoke(app, ["ai", "test"]), scan_with_ai(*options)


@pytest.mark.parametrize(
    "url", ["http://192.168.1.10:1234", "http://example.com", "https://127.0.0.1", "http://0.0.0.0"]
)
def test_an_address_that_is_not_this_computer(scan, monkeypatch, program, url) -> None:
    forbid_provider(monkeypatch)
    write(f"PATCHWORK_AI_PROVIDER={program.name}\nPATCHWORK_AI_MODEL={MODEL}\n{URL}={url}")

    for result in (*both(), runner.invoke(app, ["ai", "status"])):
        assert result.exit_code == 2 and url not in result.output
        assert result.stderr.startswith(
            f"PATCHWORK_AI_URL (settings file) is not an address of this computer that "
            f"{program.label} can have. Example: http://127.0.0.1:"
        )
    assert scan.collect_calls == 0


@pytest.mark.parametrize("url", ["http://127.0.0.1:4321/v1", "http://localhost:4321/v1/"])
def test_ollama_needs_an_address_without_a_path(scan, url) -> None:
    write(f"{URL}={url}")

    for result in both():
        assert result.exit_code == 2 and result.stderr == (
            "PATCHWORK_AI_URL (settings file) has a path, and Ollama needs an address without one. "
            "Write http://127.0.0.1:4321\n"
        )


def test_another_program_needs_an_address(scan) -> None:
    write(f"PATCHWORK_AI_PROVIDER=other\nPATCHWORK_AI_MODEL={MODEL}")

    for result in both():
        assert result.exit_code == 2 and EXAMPLE in result.stderr
        assert "PATCHWORK_AI_URL is not set: PATCHWORK_AI_PROVIDER=other" in result.stderr
    assert scan.collect_calls == 0


def test_a_scan_needs_a_model_except_with_ollama(scan, program) -> None:
    if program is OLLAMA:
        pytest.skip("Ollama has a default model")
    write(f"PATCHWORK_AI_PROVIDER={program.name}\n{URL}=http://127.0.0.1:1")

    result = scan_with_ai()

    assert (result.exit_code, scan.collect_calls) == (2, 0)
    assert result.stderr == (
        f"PATCHWORK_AI_MODEL is not set: {program.label} needs the name of a model. "
        "To see the names: patchwork ai test\n"
    )


@pytest.mark.parametrize("model", ["gemma4:cloud", "gpt-oss:120b-cloud"])
def test_a_model_of_the_servers_of_ollama(scan, program, model) -> None:
    reason = "runs on the servers of Ollama, not on this computer. Choose another model.\n"
    named = f"names a model that {reason}"
    settings = f"PATCHWORK_AI_PROVIDER={program.name}\n{URL}=http://127.0.0.1:1\n"
    write(f"{settings}PATCHWORK_AI_MODEL={model}")
    refused = both()
    write(settings)
    option = scan_with_ai("--ai-model", model)

    for result in refused:
        assert result.exit_code == 2
        assert result.stderr == f"PATCHWORK_AI_MODEL (settings file) {named}"
    assert option.exit_code == 2 and option.stderr == f"AI setting refused: This model {reason}"
    assert scan.collect_calls == 0


# --- A scan with each program ---


def test_a_scan_uses_the_chosen_program(scan, tmp_path, program) -> None:
    with FakeAIServer((200, answer(program, GOOD), {})) as server:
        write(f"PATCHWORK_AI_PROVIDER={program.name}\n{URL}={server.url}")
        result = scan_with_ai("--ai-model", MODEL)

    ai = document(tmp_path)["ai"]
    assert result.exit_code == 0, result.output
    assert (ai["provider"], ai["model"], ai["fallback"]) == (program.name, MODEL, 0)
    assert (
        f"Local AI explanations requested ({program.label} on this computer, model {MODEL})."
        in result.stderr
    )
    assert set(server.lines) == {chat_line(program)}


HINT = "To find out what to do: patchwork ai test"


def failing_scan(scan, program, *answers, model: str = MODEL, delay: float = 0):
    """A scan with an AI that fails. Its texts and its code must be the ones of the base."""
    scan.ratings = (
        ("CVE-2021-23017", 9.8, Severity.CRITICAL),
        ("CVE-2020-11022", 6.1, Severity.MEDIUM),
        ("CVE-2018-7600", 9.8, Severity.CRITICAL),
    )
    plain = scan_with_ai("--fail-on", "low", ai=False)
    with FakeAIServer(*answers, delay=delay) as server:
        write(
            f"PATCHWORK_AI_PROVIDER={program.name}\nPATCHWORK_AI_MODEL={model}\n{URL}={server.url}"
        )
        result = scan_with_ai("--force", "--fail-on", "low")
    assert result.exit_code == plain.exit_code == 1 and SECRET not in result.output
    assert result.stderr.count(HINT) == 1 and result.stderr.index(HINT) > result.stderr.index(
        "Warning"
    )
    return result, server


@pytest.mark.parametrize(
    ("status", "cause"),
    [
        (404, "does not know this model or this endpoint (404)."),
        (401, "it asks for a key"),
        (500, "answered HTTP 500."),
    ],
)
def test_a_scan_says_why_the_program_failed(scan, program, status, cause) -> None:
    result, server = failing_scan(scan, program, (status, {"error": SECRET}, {}))

    assert f"Warning: {program.label}" in result.stderr and cause in result.stderr
    assert f"Warning: {program.label} was no longer called for the rest" in result.stderr
    assert len(server.requests) == 2


def test_a_scan_with_a_program_that_is_closed(scan, tmp_path, program) -> None:
    with FakeAIServer(models()) as server:
        pass
    write(f"PATCHWORK_AI_PROVIDER={program.name}\nPATCHWORK_AI_MODEL={MODEL}\n{URL}={server.url}")

    result = scan_with_ai()

    assert result.exit_code == 0 and document(tmp_path)["ai"]["adapted"] == 0
    assert f"Warning: {program.label} is unreachable on the loopback." in result.stderr
    assert result.stderr.count(HINT) == 1


def test_a_program_that_is_too_slow_is_called_once(scan, monkeypatch, program) -> None:
    monkeypatch.setattr(provider, "LOCAL_TIMEOUT_SECONDS", 0.1)

    result, server = failing_scan(scan, program, (200, answer(program, GOOD), {}), delay=0.4)

    assert len(server.requests) == 1
    assert result.stderr.count("AI explanation: text ") == 1
    assert f"Warning: {program.label} did not answer within the time limit." in result.stderr


def test_a_text_that_the_checks_refuse_is_not_a_failure_of_the_ai(scan, program) -> None:
    with FakeAIServer((200, answer(program, "no JSON"), {})) as server:
        write(
            f"PATCHWORK_AI_PROVIDER={program.name}\nPATCHWORK_AI_MODEL={MODEL}\n{URL}={server.url}"
        )
        result = scan_with_ai()

    assert result.exit_code == 0 and "rejected by the checks" in result.stderr
    assert HINT not in result.stderr and "no longer called" not in result.stderr


@pytest.mark.parametrize("reason", [["stop"], {"a": 1}, 3, True])
def test_a_strange_end_never_stops_a_scan(scan, tmp_path, program, reason) -> None:
    body = answer(program, GOOD)
    if program is OLLAMA:
        body["done_reason"] = reason
    else:
        body["choices"][0]["finish_reason"] = reason
    with FakeAIServer((200, body, {})) as server:
        write(
            f"PATCHWORK_AI_PROVIDER={program.name}\nPATCHWORK_AI_MODEL={MODEL}\n{URL}={server.url}"
        )
        result = scan_with_ai(formats=("json", "markdown", "html"))

    assert result.exit_code == 0 and all((tmp_path / name).exists() for name in NAMES)


# --- Display ---


def test_status_shows_what_is_missing_and_sends_nothing() -> None:
    write("PATCHWORK_AI_PROVIDER=other")

    result = runner.invoke(app, ["ai", "status"])

    assert result.exit_code == 0
    assert result.stdout.splitlines()[1:4] == [
        "AI: other (settings file)",
        "Address: not set",
        "Model: not set (to see the names: patchwork ai test)",
    ]
    assert "ollama pull" not in result.stdout


def test_the_help_and_the_status_name_every_ai() -> None:
    described = one_line(runner.invoke(app, ["scan", "--help"]).output)
    status = runner.invoke(app, ["ai", "status"]).stdout

    for known in (", ".join(LOCAL_PROVIDERS), ", ".join(ONLINE_PROVIDERS)):
        assert known in described and known in status
    assert " test Try the chosen AI" in one_line(runner.invoke(app, ["ai", "--help"]).output)
