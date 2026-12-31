"""``--ai online``, ``ai test`` and ``ai status`` with fake online services."""

import json
import socket

import httpx
import pytest
from typer.testing import CliRunner

from patchwork import cli
from patchwork.ai.programs import SERVICES
from patchwork.cli import app
from patchwork.report.model import FALLBACK_WARNINGS
from patchwork.settings import KEYS
from tests.fakes import FakeAIServer
from tests.unit.online_fakes import (
    FAKE_KEYS,
    HOSTS,
    MODEL,
    FakeService,
    answer_of,
    claude,
    service,
    settings_of,
    waits,
)
from tests.unit.test_ai_connectors import envelope
from tests.unit.test_cli_ai import GOOD, document, kb_text, scan
from tests.unit.test_cli_ai import run as run_scan
from tests.unit.test_cli_reports import NAMES
from tests.unit.test_cli_settings import one_line, write

__all__ = ["scan", "service", "waits"]  # fixtures

runner = CliRunner()
SITE = "lab.example"  # the address of the scanned site
OK = (200, envelope(GOOD), {})


@pytest.fixture(autouse=True)
def no_dns(monkeypatch) -> None:
    def refuse(*arguments: object, **options: object) -> None:
        raise AssertionError("no DNS query")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)


@pytest.fixture(params=SERVICES)
def name(request) -> str:
    return request.param


def scan_online(*arguments: str, formats: tuple[str, ...] = ("json", "markdown", "html")):
    return run_scan("--ai", "online", *arguments, formats=formats, ai=False)


def ai_test(*arguments: str):
    return runner.invoke(app, ["ai", "test", *arguments])


def no_key(*texts: str) -> None:
    for text in texts:
        assert not [service for service, key in FAKE_KEYS.items() if key in text]


def written(folder) -> list[str]:
    """The reports and the file of the cache, as they are on the disk."""
    paths = [folder / name for name in NAMES if (folder / name).exists()]
    paths += [path for path in cli.CACHE_PATH.parent.glob("*") if path.is_file()]
    paths.remove(cli.SETTINGS_PATH)
    return [path.read_bytes().decode("utf-8", "replace") for path in paths]


# --- A scan ---


def test_a_scan_with_each_service(scan, service: FakeService, tmp_path, name) -> None:
    write(settings_of(name))
    service.will((200, answer_of(name, GOOD), {}))

    result = scan_online()

    assert result.exit_code == 0, result.output
    label = SERVICES[name].label
    assert (
        f"Online AI explanations requested ({label}, model {MODEL}): the name and version of each "
        f"component and the text of its fix go to {HOSTS[name]}, never the address of the site."
    ) in result.stderr
    data = document(tmp_path)
    assert (data["ai"]["status"], data["ai"]["provider"]) == ("completed", name)
    assert data["ai"]["adapted"] == data["ai"]["eligible"] > 0
    assert service.requests and {r.url.host for r in service.requests} == {HOSTS[name]}
    for request in service.requests:
        assert request.headers["authorization"] == f"Bearer {FAKE_KEYS[name]}"
        no_key(request.content.decode())
        assert SITE not in str(request.url) + str(request.headers) + request.content.decode()
    files = written(tmp_path)
    assert len(files) >= 4
    no_key(result.output, *files)


def test_the_second_scan_uses_the_cache(scan, service: FakeService) -> None:
    write(settings_of("groq"))
    service.will(OK)
    scan_online()
    sent = len(service.requests)

    assert scan_online("--force").exit_code == 0
    assert len(service.requests) == sent


FAILURES = {
    "401": (401, {}),
    "402": (402, {}),
    "403": (403, {}),
    "404": (404, {}),
    "400": (400, {}),
    "429": (429, {}),
    "429 long": (429, {"Retry-After": "3600"}),
    "429 short": (429, {"Retry-After": "2"}),
    "500": (500, {}),
    "503": (503, {}),
    "302": (302, {"Location": "https://evil.example/"}),
    "repeated": (200, {}),
}
AT_ONCE = {"401", "402", "403", "429", "429 long"}


@pytest.mark.parametrize("case", FAILURES)
def test_a_failure_keeps_the_text_of_the_base(
    scan, service: FakeService, waits, tmp_path, case
) -> None:
    status, headers = FAILURES[case]
    key = FAKE_KEYS["groq"]
    body = envelope(GOOD.replace("Mettre", key)) if status == 200 else {"error": f"bad {key}"}
    write(settings_of("groq"))
    service.will((status, body, {**headers, "X-Key": key}))
    run_scan(ai=False)
    before = kb_text(document(tmp_path))

    result = scan_online("--force")

    data = document(tmp_path)
    assert result.exit_code == 0 and kb_text(data) == before
    assert data["ai"]["adapted"] == 0 < data["ai"]["eligible"]
    assert FALLBACK_WARNINGS["unavailable"] in result.stderr
    assert "Groq was no longer called for the rest of the scan." in result.stderr
    if case in AT_ONCE:
        assert len(service.requests) == 1
    assert {request.url.host for request in service.requests} == {"api.groq.com"}
    no_key(result.output, *written(tmp_path))


def test_the_waits_are_displayed(scan, service: FakeService, waits, tmp_path) -> None:
    write(settings_of("groq"))
    service.will((429, {}, {"Retry-After": "12"}), OK)

    result = scan_online()

    assert result.exit_code == 0 and waits == [12.0]
    assert "Groq asks to wait: next try in 12 second(s)." in result.stderr
    ai = document(tmp_path)["ai"]
    assert ai["adapted"] == ai["eligible"] > 0


def test_a_model_that_thinks_for_too_long(scan, service: FakeService) -> None:
    write(settings_of("groq"))
    service.will((200, envelope("{", finish_reason="length"), {}))

    for result in (scan_online(), ai_test()):
        assert "This model thinks for too long: choose another one." in result.stderr


# --- Nothing is sent ---


def refused(service: FakeService, *arguments: str):
    result = scan_online(*arguments)
    assert result.exit_code == 2 and service.requests == []
    no_key(result.output)
    return result


@pytest.mark.parametrize("agreement", ["", "no"])
def test_without_an_agreement(scan, service: FakeService, name, agreement) -> None:
    write(settings_of(name, agreement=agreement))

    results = [refused(service), ai_test()]

    for result in results:
        assert result.exit_code == 2
        for text in (
            "the name and the version of each component",
            "nginx 1.18.0",
            "the text of its fix",
            "the address of the site, its pages, the report",
            f"{SERVICES[name].label} ({HOSTS[name]})",
            "your account and your IP address",
            "PATCHWORK_AI_ONLINE=yes",
            str(cli.SETTINGS_PATH),
        ):
            assert text in result.stderr
    assert service.requests == [] and scan.collect_calls == 0


def test_an_unknown_agreement(scan, service: FakeService) -> None:
    write(settings_of("groq", agreement="oui"))

    for result in (refused(service), ai_test()):
        assert result.exit_code == 2 and "Write yes or no." in result.stderr
    assert service.requests == []


def test_without_a_key(scan, service: FakeService, name) -> None:
    write(settings_of(name, **{KEYS[name]: ""}))

    for result in (refused(service), ai_test()):
        assert result.exit_code == 2
        assert f"{KEYS[name]} is not set" in result.stderr
        assert str(cli.SETTINGS_PATH) in result.stderr
        assert (SERVICES[name].keys_page or "") in result.stderr
    assert service.requests == [] and scan.collect_calls == 0


def test_without_a_model(scan, service: FakeService, name) -> None:
    write(settings_of(name, model=""))

    assert "PATCHWORK_AI_MODEL is not set" in refused(service).stderr
    assert scan.collect_calls == 0


def test_the_option_and_the_settings_must_agree(scan, service: FakeService, name) -> None:
    write(settings_of(name))
    local = run_scan()
    assert local.exit_code == 2 and "use --ai online" in local.stderr

    for program in ("ollama", "vllm"):
        write(settings_of(program))
        assert "use --ai local" in refused(service).stderr
    write("")
    assert "use --ai local" in refused(service).stderr
    assert service.requests == [] and scan.collect_calls == 0


def test_the_address_of_a_known_service_cannot_be_changed(scan, service: FakeService, name) -> None:
    write(settings_of(name, PATCHWORK_AI_URL="http://evil.example/v1"))

    for result in (refused(service), ai_test()):
        assert result.exit_code == 2 and "PATCHWORK_AI_URL (settings file)" in result.stderr
        assert "evil" not in result.output
    write(settings_of(name, PATCHWORK_AI_URL="https://evil.example/v1"))
    if name != "other-online":
        assert "whose address is fixed" in refused(service).stderr
    assert service.requests == []


def test_the_other_service_needs_an_address(scan, service: FakeService) -> None:
    write(settings_of("other-online", PATCHWORK_AI_URL=""))

    assert "PATCHWORK_AI_URL is not set" in refused(service).stderr


@pytest.mark.parametrize("provider", ["ollama", "groq", "other-online"])
@pytest.mark.parametrize("service_of_the_key", FAKE_KEYS)
def test_a_key_in_the_place_of_the_model(
    scan, service: FakeService, provider, service_of_the_key
) -> None:
    key = FAKE_KEYS[service_of_the_key]
    if service_of_the_key == "other-online" and provider != "other-online":
        pytest.skip("only the key of the chosen service is known, and this one has no known form")
    choice = "local" if provider == "ollama" else "online"
    write(settings_of(provider, model=key))
    by_setting = [run_scan("--ai", choice, ai=False), ai_test()]
    by_setting.append(runner.invoke(app, ["ai", "status"]))
    write(settings_of(provider))
    by_option = run_scan("--ai", choice, "--ai-model", key, ai=False)

    for result in (*by_setting, by_option):
        assert result.exit_code == 2 and "looks like a key" in result.stderr
        no_key(result.output)
    assert service.requests == [] and scan.collect_calls == 0


def test_a_local_scan_never_goes_online(scan, service: FakeService) -> None:
    with FakeAIServer((200, envelope(GOOD), {})) as server:
        write(settings_of("vllm", PATCHWORK_AI_URL=server.url))
        result = run_scan()

    assert result.exit_code == 0 and "Local AI explanations requested" in result.stderr
    assert server.requests and service.requests == []
    for _, _, headers, body in server.requests:
        assert "authorization" not in headers
        no_key(str(headers), body.decode())


# --- ai test ---


def test_the_check_of_each_service(service: FakeService, name) -> None:
    write(settings_of(name))
    service.will((200, answer_of(name, GOOD), {}))

    result = ai_test()

    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines() == [
        f"AI: {SERVICES[name].label}",
        f"Address: {HOSTS[name]}",
        f"Model: {MODEL}",
        "It works: an explanation that passes the checks, in 1 second(s).",
        "To use it, add this to a scan: --ai online --format html",
    ]
    assert result.stderr == "Waiting for its answer, 60 seconds at most.\n"
    assert len(service.requests) == 1
    no_key(result.output)


@pytest.mark.parametrize(
    ("status", "headers", "code", "text"),
    [
        (401, {}, 2, "Groq refused the key (401)."),
        (402, {}, 3, "no credit left"),
        (403, {}, 3, "this account or this country"),
        (429, {}, 3, "a limit is reached"),
        (429, {"Retry-After": "20"}, 3, "asks to wait for 20 second(s)"),
        (503, {"Retry-After": "20"}, 3, "asks to wait for 20 second(s)"),
        (429, {"Retry-After": "61"}, 3, "asks to wait for 61 second(s)"),
        (503, {"Retry-After": "61"}, 3, "asks to wait for 61 second(s)"),
        (503, {}, 3, "is not available now"),
        (500, {}, 3, "HTTP 500"),
    ],
)
def test_the_check_of_a_service_that_refuses(
    service: FakeService, waits, status, headers, code, text
) -> None:
    write(settings_of("groq"))
    service.will((status, {"error": FAKE_KEYS["groq"]}, headers))

    result = ai_test()

    assert result.exit_code == code and text in result.stderr
    assert len(service.requests) == 1 and waits == []
    waits_in_a_scan = "A scan would wait for this time, then try once more."
    assert (waits_in_a_scan in result.stderr) is (headers == {"Retry-After": "20"})
    assert ("A scan would show the text" in result.stderr) is (
        status != 401 and waits_in_a_scan not in result.stderr
    )
    if status == 401:
        assert "GROQ_API_KEY" in result.stderr and "console.groq.com/keys" in result.stderr
    no_key(result.output)


@pytest.mark.parametrize("error", [httpx.ConnectError("x"), httpx.ReadTimeout("x")])
def test_the_check_without_an_answer(service: FakeService, error) -> None:
    write(settings_of("other-online"))
    service.will(error)

    result = ai_test()

    assert result.exit_code == 3
    assert ("ai.example.com" if isinstance(error, httpx.ConnectError) else "60") in result.stderr


def test_the_names_of_the_models(service: FakeService, name) -> None:
    write(settings_of(name, model=""))
    names = ["paid-1", "a:free", "paid-2", "b:free", FAKE_KEYS[name], *(f"m{n}" for n in range(30))]
    service.will((200, {"data": [{"id": item} for item in names]}, {}))

    result = ai_test()

    lines = result.stderr.splitlines()
    first = lines.index(f"Models of {SERVICES[name].label}:") + 1
    assert result.exit_code == 2
    assert lines[first : first + 4] == ["  a:free", "  b:free", "  paid-1", "  paid-2"]
    assert len([line for line in lines if line.startswith("  ")]) == 21  # 20 names, "and ..."
    assert (SERVICES[name].models_page or "") in result.stderr
    assert ("does not check your key" in result.stderr) is (name in {"openrouter", "ovhcloud"})
    assert [request.method for request in service.requests] == ["GET"]
    no_key(result.output)


@pytest.mark.parametrize("listed", [True, False])
def test_the_suggested_model_is_shown_only_if_the_service_has_it(
    service: FakeService, name, listed
) -> None:
    suggested = SERVICES[name].suggested
    write(settings_of(name, model=""))
    names = [f"m{number}" for number in range(30)] + ([suggested] if listed and suggested else [])
    service.will((200, {"data": [{"id": item} for item in names]}, {}))

    result = ai_test()

    lines = result.stderr.splitlines()
    assert result.exit_code == 2 and (suggested is None) is (name == "other-online")
    if listed and suggested:
        assert lines.index(f"Suggested: {suggested}") + 1 == lines.index(
            f"Models of {SERVICES[name].label}:"
        )
    else:
        assert "Suggested" not in result.output
        assert suggested is None or suggested not in result.output


@pytest.mark.parametrize("reason", [["stop"], {"a": 1}, 3, True])
def test_a_strange_end_never_stops_a_scan(
    scan, service: FakeService, tmp_path, name, reason
) -> None:
    write(settings_of(name))
    service.will((200, answer_of(name, GOOD, reason), {}))

    result = scan_online()

    assert result.exit_code == 0 and document(tmp_path)["ai"]["adapted"] == 0
    assert all((tmp_path / report).exists() for report in NAMES)
    assert result.stderr.count("To find out what to do: patchwork ai test") == 1
    assert ai_test().exit_code == 3


def test_an_unknown_model(service: FakeService) -> None:
    write(settings_of("openrouter"))
    service.will((404, {}, {}), (200, {"data": [{"id": "x:free"}]}, {}))

    result = ai_test()

    assert result.exit_code == 2 and "  x:free" in result.stderr
    assert "https://openrouter.ai/settings/privacy" in result.stderr


@pytest.mark.parametrize("status", [401, 429, 500])
def test_no_list_of_models(service: FakeService, status) -> None:
    write(settings_of("groq", model=""))
    service.will((status, {}, {}))

    result = ai_test()

    assert result.exit_code == (3 if status == 429 else 2)
    assert "A scan would" not in result.stderr  # without a model, there would be no scan
    assert ("Run this command again later." in result.stderr) is (status == 429)
    if status == 500:
        assert "https://console.groq.com/docs/models" in result.stderr


@pytest.mark.parametrize("model", ["a@b:1", "~vendor/latest"])
def test_the_check_of_the_model_of_the_option(service: FakeService, name, model) -> None:
    write(settings_of(name, model="from-the-file"))
    service.will((200, answer_of(name, GOOD), {}))

    result = ai_test("--ai-model", model)

    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines()[2] == f"Model: {model}"
    assert result.stdout.splitlines()[-1] == (
        f'To use it, add this to a scan: --ai online --ai-model "{model}" --format html'
    )
    assert json.loads(service.requests[0].content)["model"] == model


def test_a_key_given_as_the_model_of_the_check(service: FakeService, name) -> None:
    write(settings_of(name))
    for key in (FAKE_KEYS[name], f"@{FAKE_KEYS[name]}", f"a~{FAKE_KEYS[name]}"):
        result = ai_test("--ai-model", key)

        assert result.exit_code == 2 and result.stdout == ""
        assert result.stderr.startswith("AI setting refused: ")
        no_key(result.output)
    assert service.requests == []


def test_two_different_causes_give_one_hint(scan, service: FakeService) -> None:
    write(settings_of("groq"))
    service.will((500, {}, {}), (200, {"choices": 3}, {}))

    result = scan_online()

    warnings = [line for line in result.stderr.splitlines() if line.startswith("Warning: Groq")]
    assert len(service.requests) == 2 and len(set(warnings)) == 3  # two causes, then given up
    assert result.stderr.count("To find out what to do: ") == 1
    assert "To find out what to do: patchwork ai test\n" in result.stderr


# --- Claude ---


def test_a_text_that_claude_refuses_does_not_stop_the_other_ones(
    scan, service: FakeService, tmp_path
) -> None:
    write(settings_of("anthropic"))
    refusal = (200, claude("S3cr3t-refusal", stop_reason="refusal"), {})
    service.will(refusal, refusal, (200, claude(GOOD), {}))

    result = scan_online()

    data = document(tmp_path)["ai"]
    texts = [json.dumps(body, sort_keys=True) for body in service.bodies]
    assert result.exit_code == 0 and data["adapted"] > 0
    assert len(texts) == len(set(texts)) > 2  # a refused text is not asked for again
    assert result.stderr.count("Anthropic refused to explain a text") == 1
    assert "no longer called" not in result.stderr
    assert result.stderr.count("To find out what to do: patchwork ai test") == 1
    assert "S3cr3t" not in result.output + "".join(written(tmp_path))


def test_the_check_when_claude_refuses(service: FakeService) -> None:
    write(settings_of("anthropic"))
    service.will((200, claude("S3cr3t-refusal", stop_reason="refusal"), {}))

    result = ai_test()

    assert result.exit_code == 3 and len(service.requests) == 1
    assert "Anthropic refused to explain a text: its safety rules" in result.stderr
    assert "Another model can accept it." in result.stderr and "S3cr3t" not in result.output


@pytest.mark.parametrize("model", [MODEL, ""])
def test_the_check_names_the_causes_of_a_400(service: FakeService, model) -> None:
    write(settings_of("anthropic", model=model))
    service.will((400, {"error": {"message": "S3cr3t"}}, {}))

    result = ai_test()

    assert result.exit_code == 3 and "Anthropic answered HTTP 400." in result.stderr
    for cause in ("limited to a single workspace", "a spend limit", "/keys/api-keys"):
        assert cause in result.stderr
    assert "S3cr3t" not in result.output and "workspace-id" not in result.output
    assert ("A scan would show the text" in result.stderr) is bool(model)
    # both forms of the question, and never the list: it cannot tell the cause
    assert [r.method for r in service.requests] == (["POST", "POST"] if model else ["GET"])


def test_the_check_when_claude_has_too_many_requests(service: FakeService) -> None:
    write(settings_of("anthropic"))
    service.will((529, {}, {}))

    result = ai_test()

    assert result.exit_code == 3 and "Anthropic is not available now (529)." in result.stderr


def test_an_unknown_model_of_claude(service: FakeService) -> None:
    write(settings_of("anthropic", model="claude-none"))
    service.will((404, {}, {}), (200, {"data": [{"id": "claude-haiku-5-5"}]}, {}))

    result = ai_test()

    assert result.exit_code == 2 and "Suggested: claude-haiku-5-5" in result.stderr


# --- ai status and the help ---


def test_the_status_of_each_service(service: FakeService, name) -> None:
    write(settings_of(name))
    found = runner.invoke(app, ["ai", "status"])
    write(settings_of(name, agreement="", **{KEYS[name]: ""}))
    missing = runner.invoke(app, ["ai", "status"])

    assert "Limits: 60 s per call" in found.stdout and "install" not in found.stdout
    assert "after 2 consecutive errors, the provider" in found.stdout
    assert "too late" not in found.stdout  # a rule of the AIs of this computer only
    label = SERVICES[name].label
    assert found.exit_code == missing.exit_code == 0
    assert "Online AI allowed: yes (settings file)" in found.stdout
    assert f"Key of {label}: {KEYS[name]} found (settings file)" in found.stdout
    assert "Online AI allowed: no (default)" in missing.stdout
    assert f"Key of {label}: {KEYS[name]} not set" in missing.stdout
    assert HOSTS[name] in found.stdout and f"{HOSTS[name]}/" not in found.stdout
    assert service.requests == []
    no_key(found.output, missing.output)


def test_a_key_of_the_environment(service: FakeService, monkeypatch) -> None:
    write(settings_of("groq"))
    monkeypatch.setenv("GROQ_API_KEY", "fake-key-of-the-environment")
    service.will(OK)

    assert ai_test().exit_code == 0
    assert "GROQ_API_KEY found (environment)" in runner.invoke(app, ["ai", "status"]).stdout
    assert service.requests[0].headers["authorization"] == "Bearer fake-key-of-the-environment"


def test_the_help_describes_the_online_ai() -> None:
    text = one_line(runner.invoke(app, ["scan", "--help"]).output)

    assert "local|online" in text and "never the address of the site" in text
    assert "key" not in json.dumps([p for p in text.split() if p.startswith("--")])


@pytest.mark.parametrize("model", ["a b", "-x", "../x", "/x", "a\\b"])
def test_an_invalid_model_name(scan, service: FakeService, model) -> None:
    write(settings_of("groq"))

    assert "Invalid Groq model name." in refused(service, "--ai-model", model).stderr
    assert scan.collect_calls == 0
