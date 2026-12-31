"""The settings of the user: the sources, the format of the file, and what is never shown."""

import ast
import os
import re
from pathlib import Path

import pytest

from patchwork import settings as module
from patchwork.ai.programs import PROGRAMS, SERVICES
from patchwork.settings import (
    KEYS,
    KNOWN_SETTINGS,
    LOCAL_PROVIDERS,
    MAX_BYTES,
    MODEL,
    NVD_KEY,
    ONLINE,
    ONLINE_PROVIDERS,
    PROVIDER,
    PROVIDERS,
    Settings,
    SettingsError,
    create_settings_file,
    load_settings,
)

KEY = "fake-key-for-tests"
MARKER = "zq7Marker"


@pytest.fixture
def path(tmp_path) -> Path:
    return tmp_path / ".env"


def load(path: Path, content: str | bytes, **environment: str) -> Settings:
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    return load_settings(path, environment)


def value(settings: Settings, name: str) -> str | None:
    setting = settings.get(name)
    return None if setting is None else setting.value.get_secret_value()


# --- Sources ---


@pytest.mark.parametrize("name", [name for name in KNOWN_SETTINGS if name not in KEYS.values()])
def test_the_environment_comes_before_the_file(path, name) -> None:
    content = f"{name}=from-file"

    both = load(path, content, **{name: "from-environment"}).get(name)
    file_only = load(path, content).get(name)

    assert (both.value.get_secret_value(), both.source) == ("from-environment", "environment")
    assert (file_only.value.get_secret_value(), file_only.source) == ("from-file", "settings file")


@pytest.mark.parametrize("empty", ["", "  ", "\t", "\u00a0"])
def test_an_empty_value_counts_as_absent(path, empty) -> None:
    from_file = load(path, f"{MODEL}=from-file", **{MODEL: empty}).get(MODEL)

    assert from_file.source == "settings file"
    assert load(path, f"{MODEL}={empty}\n{NVD_KEY}='{empty}'").values == {}


@pytest.mark.parametrize("chosen", [*KEYS, "ollama", None, "unknown"])
def test_only_the_key_of_the_chosen_service_is_kept(path, chosen) -> None:
    written = {name: f"fake-{service}" for service, name in KEYS.items()}
    if chosen is not None:
        written[PROVIDER] = chosen
    content = "\n".join(f"{name}={text}" for name, text in written.items())

    for settings in (load(path, content), load(path, "", **written)):
        kept = {name for name in KEYS.values() if settings.get(name) is not None}
        assert kept == ({KEYS[chosen]} if chosen in KEYS else set())


@pytest.mark.parametrize(
    ("written", "expected"),
    [("", (False, "default")), ("no", (False, "settings file")), ("yes", (True, "settings file"))],
)
def test_the_agreement(path, written, expected) -> None:
    assert load(path, f"{ONLINE}={written}").online_agreement() == expected


@pytest.mark.parametrize("written", ["Yes", "true", "1", MARKER])
def test_any_other_agreement_is_refused(path, written) -> None:
    with pytest.raises(SettingsError) as error:
        load(path, f"{ONLINE}={written}").online_agreement()

    assert str(error.value) == (
        "PATCHWORK_AI_ONLINE (settings file) has an unknown value. Write yes or no."
    )


def test_without_a_file_or_a_variable_there_are_only_the_default_values(path) -> None:
    settings = load_settings(path, {"OTHER": "x"})

    assert settings == Settings() and not settings.file_found
    assert settings.provider() == ("ollama", "default") and settings.nvd_key() is None


def test_a_file_in_place_of_the_folder_means_that_there_is_no_settings_file(tmp_path) -> None:
    (tmp_path / "folder").touch()

    assert not load_settings(tmp_path / "folder" / ".env", {}).file_found


def test_the_values_are_the_programs_of_the_code() -> None:
    assert LOCAL_PROVIDERS == tuple(PROGRAMS) and ONLINE_PROVIDERS == tuple(SERVICES)
    assert PROVIDERS == LOCAL_PROVIDERS + ONLINE_PROVIDERS and len(PROVIDERS) == 14


def test_the_values_never_go_in_the_environment(path) -> None:
    load(path, f"{NVD_KEY}={KEY}\n{MODEL}=a:1b")

    assert not set(KNOWN_SETTINGS) & set(os.environ)


# --- Format ---


@pytest.mark.parametrize(
    ("written", "expected"),
    [
        ("a:1b", "a:1b"),
        (" a:1b ", "a:1b"),
        ('"a:1b"', "a:1b"),
        ("'a:1b'", "a:1b"),
        ('" a:1b \'" ', "a:1b '"),
        ("a:1b # note", "a:1b"),
        ("a:1b\t#note", "a:1b"),
        ("'a # b' # it's a note", "a # b"),
        ("a#b", "a#b"),
        ("a=b==", "a=b=="),
        ("${HOME}", "${HOME}"),
        (r"a\nb", r"a\nb"),
        (" # note", None),
        ("", None),
        ('""', None),
        ("'' # note", None),
    ],
)
@pytest.mark.parametrize("name", [MODEL, f"  {MODEL} ", f"{MODEL}\t"])
def test_the_forms_of_a_value(path, name, written, expected) -> None:
    assert value(load(path, f"{name}={written}"), MODEL) == expected


@pytest.mark.parametrize("bom", [b"", b"\xef\xbb\xbf"], ids=["plain", "bom"])
@pytest.mark.parametrize("end", [b"\n", b"\r\n"], ids=["linux", "windows"])
def test_the_encodings_and_the_ends_of_lines(path, bom, end) -> None:
    lines = ("PATCHWORK_AI_MODEL=a:1b", "", "   ", "# é = note", "  # note", "NVD_API_KEY=k")

    settings = load(path, bom + end.join(line.encode() for line in lines))

    assert (value(settings, MODEL), value(settings, NVD_KEY)) == ("a:1b", "k")


def test_the_largest_file(path) -> None:
    content = f"{MODEL}=a:1b\n#".encode().ljust(MAX_BYTES, b"x")

    assert value(load(path, content), MODEL) == "a:1b"
    with pytest.raises(SettingsError, match=r"\.env: larger than 64 KiB\.$"):
        load(path, content + b"x")


# --- Refused lines ---

UNKNOWN = (
    "unknown setting. Known settings: "
    "PATCHWORK_AI_PROVIDER, PATCHWORK_AI_MODEL, PATCHWORK_AI_URL, "
    "PATCHWORK_AI_ONLINE, GROQ_API_KEY, MISTRAL_API_KEY, "
    "OPENROUTER_API_KEY, SCALEWAY_API_KEY, OVHCLOUD_API_KEY, OPENAI_API_KEY, "
    "ANTHROPIC_API_KEY, PATCHWORK_AI_KEY, NVD_API_KEY."
)
UNCLOSED = "a quotation mark is not closed."
AFTER = "text after the closing quotation mark. A note starts with a space and #."


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        (MARKER, "no = on this line. Write NAME=value."),
        (f"{MARKER}=x", UNKNOWN),
        (f"={MARKER}", UNKNOWN),
        (f"export {MODEL}={MARKER}", UNKNOWN),
        (f"{MODEL.lower()}={MARKER}", UNKNOWN),
        (f'{MODEL}="{MARKER}', UNCLOSED),
        (f"{MODEL}='{MARKER}\"", UNCLOSED),
        (f'{MODEL}="{MARKER}"{MARKER}', AFTER),
        (f'{MODEL}="{MARKER}" {MARKER}', AFTER),
        (f'{MODEL}="{MARKER}"#{MARKER}', AFTER),
        (f"{NVD_KEY}={MARKER}", "this setting is already on line 2. Keep only one of them."),
    ],
)
def test_a_refused_line_is_named_by_its_number_only(path, line, reason) -> None:
    with pytest.raises(SettingsError) as error:
        load(path, f"# note\n{NVD_KEY}={KEY}\n\n{line}\n")

    assert str(error.value) == f"Settings file {path}, line 4: {reason}"


@pytest.mark.parametrize("encoding", ["utf-16", "latin-1"])
def test_another_encoding_is_refused_without_the_content(path, encoding) -> None:
    with pytest.raises(SettingsError) as error:
        load(path, f"# é\n{NVD_KEY}={KEY}".encode(encoding))

    assert str(error.value) == f"Settings file {path}: not in UTF-8. Save it in UTF-8."
    assert error.value.__cause__ is None and error.value.__suppress_context__


def test_a_file_that_cannot_be_read_is_an_error_of_the_system(path) -> None:
    path.mkdir()

    with pytest.raises(OSError):
        load_settings(path, {})


# --- Values ---


def test_an_unknown_ai_is_refused_without_its_value(path) -> None:
    with pytest.raises(SettingsError) as error:
        load(path, f"{PROVIDER}={MARKER}").provider()

    assert str(error.value) == (
        "PATCHWORK_AI_PROVIDER (settings file) has an unknown value. Known values: "
        "ollama, lmstudio, docker, llamacpp, vllm, other, groq, mistral, openrouter, scaleway, "
        "ovhcloud, openai, anthropic, other-online."
    )


@pytest.mark.parametrize("written", [KEY, f"{KEY} ", f"{KEY}\u00a0", f"\u2003{KEY}\t"])
def test_the_spaces_around_a_key_are_removed(path, written) -> None:
    from_environment = load_settings(path, {NVD_KEY: written})

    for settings in (from_environment, load(path, f"{NVD_KEY}={written}")):
        assert settings.nvd_key().get_secret_value() == KEY


@pytest.mark.parametrize("character", [" ", "\u00a0", "\u200b", "é", "\x00", "\x7f", "\ud800"])
def test_a_key_only_has_visible_ascii_characters(path, character) -> None:
    settings = load_settings(path, {NVD_KEY: f"fake{character}key"})

    with pytest.raises(SettingsError) as error:
        settings.nvd_key()

    assert str(error.value) == (
        "NVD_API_KEY (environment) contains a character that a key cannot have. Copy it again."
    )


def test_a_value_is_hidden_when_the_settings_are_displayed(path) -> None:
    settings = load(path, "\n".join(f"{name}={MARKER}" for name in KNOWN_SETTINGS))

    assert MARKER not in f"{settings!r}{settings}{settings.values}"


# --- File created by "patchwork ai setup" ---


def test_the_created_file_is_accepted_and_holds_every_setting(path) -> None:
    assert create_settings_file(path) is True

    settings = load_settings(path, {})
    names = re.findall(r"^(\w+)=", path.read_text(encoding="utf-8"), re.MULTILINE)
    assert tuple(names) == KNOWN_SETTINGS
    assert set(settings.values) == {PROVIDER, ONLINE}  # the other ones are empty
    assert settings.provider() == ("ollama", "settings file")


def test_the_created_file_describes_every_ai() -> None:
    described = re.findall(r"^#   ([\w-]+) {2,}\S", module.TEMPLATE, re.MULTILINE)

    assert tuple(described) == PROVIDERS


def test_a_file_that_exists_is_never_replaced(path) -> None:
    path.write_text("mine", encoding="utf-8")

    assert create_settings_file(path) is False
    assert path.read_text(encoding="utf-8") == "mine"


@pytest.mark.skipif(os.name != "posix", reason="Windows has no such rights")
def test_the_file_becomes_private_each_time_it_is_read(path) -> None:
    path.write_text("", encoding="utf-8")
    path.chmod(0o644)

    load_settings(path, {})

    assert path.stat().st_mode & 0o777 == 0o600


# --- Isolation ---


def test_the_module_imports_neither_the_ai_nor_the_network() -> None:
    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    imported = {
        name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import | ast.ImportFrom)
        for name in ([node.module] if isinstance(node, ast.ImportFrom) else [node.names[0].name])
    }

    assert imported == {
        *("re", "collections.abc", "dataclasses", "pathlib", "pydantic"),
        "patchwork.local_files",
    }
