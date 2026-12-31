"""The settings of the user: the environment first, then the file ``~/.patchwork/.env``.

A ``.env`` of the current folder is never read: it can come with a project that was downloaded. No
value is ever put in ``os.environ``, and no error quotes the file, because a key can be pasted on
any line. This module knows neither the AI layer nor the network.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import SecretStr

from patchwork.local_files import create_private_file, keep_private

PROVIDER = "PATCHWORK_AI_PROVIDER"
MODEL = "PATCHWORK_AI_MODEL"
URL = "PATCHWORK_AI_URL"
ONLINE = "PATCHWORK_AI_ONLINE"
NVD_KEY = "NVD_API_KEY"
# The first one is the default.
LOCAL_PROVIDERS = ("ollama", "lmstudio", "docker", "llamacpp", "vllm", "other")
# Each online service, and the name of its key.
KEYS = {
    "groq": "GROQ_API_KEY",
    "mistral": "MISTRAL_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "scaleway": "SCALEWAY_API_KEY",
    "ovhcloud": "OVHCLOUD_API_KEY",
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "other-online": "PATCHWORK_AI_KEY",
}
ONLINE_PROVIDERS = tuple(KEYS)
PROVIDERS = LOCAL_PROVIDERS + ONLINE_PROVIDERS
KNOWN_SETTINGS = (PROVIDER, MODEL, URL, ONLINE, *KEYS.values(), NVD_KEY)

# Where a value comes from, as it is shown.
ENVIRONMENT = "environment"
SETTINGS_FILE = "settings file"
DEFAULT = "default"

MAX_BYTES = 64 * 1024
_NOTE = re.compile(r"\s#")
_VISIBLE_ASCII = re.compile(r"[!-~]+")

TEMPLATE = """\
# Settings of Patchwork. Only Patchwork reads this file.
# Write NAME=value. A line that starts with # is only a note.
# This file can hold keys: never share it, never add it to Git.

# --- AI (optional) ---
# Patchwork only uses an AI when you ask for it in a scan:
#   --ai local --format html     an AI of this computer: nothing leaves it
#   --ai online --format html    an AI on the Internet: read "Online AI" below
# To check your choice: patchwork ai test

# The AI that explains the problems in simple words.
# On this computer, free:
#   ollama        https://ollama.com
#   lmstudio      https://lmstudio.ai
#   docker        Docker Model Runner, https://docs.docker.com/ai/model-runner/
#   llamacpp      https://github.com/ggml-org/llama.cpp
#   vllm          https://docs.vllm.ai
#   other         another program with the same format as OpenAI: write its address below
# Online, with your own account and key:
#   groq          free with limits, https://console.groq.com/keys
#   mistral       free with limits, https://console.mistral.ai/api-keys
#   openrouter    some free models, https://openrouter.ai/settings/keys
#   scaleway      free at first, then paid, https://console.scaleway.com/iam/api-keys
#   ovhcloud      paid, https://www.ovhcloud.com/en/public-cloud/ai-endpoints/
#   openai        paid, https://platform.openai.com/api-keys
#   anthropic     Claude, paid, https://platform.claude.com/keys/api-keys
#   other-online  another service with the same format as OpenAI: write its address below
PATCHWORK_AI_PROVIDER=ollama

# The model. Ollama has a default one; the others need a name.
# This command shows the names: patchwork ai test
PATCHWORK_AI_MODEL=

# Only for other, other-online, or a program that uses another address.
# Examples: http://127.0.0.1:8080/v1 on this computer, https://ai.example.com/v1 online
PATCHWORK_AI_URL=

# --- Online AI ---
# What Patchwork sends: the name and version of a component (for example nginx 1.18.0) and the
# text of its fix. Never the address of the site, its pages or the report.
# The service also sees your account and your IP address. It can keep the texts: read its rules.
# With the free offer of Mistral, they can be used for training unless you refuse in your account.
# To agree, write yes. Without it, nothing is sent.
PATCHWORK_AI_ONLINE=no

# Your keys. Patchwork sends a key only to its own service, and never shows it.
GROQ_API_KEY=
MISTRAL_API_KEY=
OPENROUTER_API_KEY=
SCALEWAY_API_KEY=
OVHCLOUD_API_KEY=
OPENAI_API_KEY=
ANTHROPIC_API_KEY=
# The key of other-online
PATCHWORK_AI_KEY=

# --- NVD key (optional) ---
# It makes the search for CVEs faster. It is free:
# https://nvd.nist.gov/developers/request-an-api-key
NVD_API_KEY=
"""


class SettingsError(Exception):
    """A setting or a line of the file is refused. The message never holds what was written."""


@dataclass(frozen=True, slots=True)
class Setting:
    """A value that is not empty, and its source. It stays hidden: any of them can be a key."""

    name: str
    value: SecretStr
    source: str

    def refused(self, reason: str) -> SettingsError:
        return SettingsError(f"{self.name} ({self.source}) {reason}")


@dataclass(frozen=True, slots=True)
class Settings:
    """The settings that were found. A value is only checked by the method that gives it."""

    file_found: bool = False
    values: Mapping[str, Setting] = field(default_factory=dict)
    path: Path | None = field(default=None, compare=False)

    def get(self, name: str) -> Setting | None:
        return self.values.get(name)

    def provider(self) -> tuple[str, str]:
        """The AI and the source of this choice."""
        setting = self.get(PROVIDER)
        if setting is None:
            return PROVIDERS[0], DEFAULT
        provider = setting.value.get_secret_value()
        if provider not in PROVIDERS:
            raise setting.refused(f"has an unknown value. Known values: {', '.join(PROVIDERS)}.")
        return provider, setting.source

    def online_agreement(self) -> tuple[bool, str]:
        """True if the user agrees to use an online AI, and the source of this choice."""
        setting = self.get(ONLINE)
        if setting is None:
            return False, DEFAULT
        answer = setting.value.get_secret_value()
        if answer not in {"yes", "no"}:
            raise setting.refused("has an unknown value. Write yes or no.")
        return answer == "yes", setting.source

    def place(self, name: str) -> str:
        """Where to write a setting: a variable of the environment comes before the file."""
        setting = self.get(name)
        if setting is not None and setting.source == ENVIRONMENT:
            return f"the environment variable {name}"
        place = f"{name}, in {self.path}"
        return place if self.file_found else f"{place} (to create it: patchwork ai setup)"

    def nvd_key(self) -> SecretStr | None:
        return self.key(NVD_KEY)

    def key(self, name: str) -> SecretStr | None:
        """A key, which goes in an HTTP header: visible ASCII characters only."""
        setting = self.get(name)
        if setting is None:
            return None
        if _VISIBLE_ASCII.fullmatch(setting.value.get_secret_value()) is None:
            raise setting.refused("contains a character that a key cannot have. Copy it again.")
        return setting.value


def load_settings(path: Path, environment: Mapping[str, str]) -> Settings:
    """Reads the file, if there is one, and the variables that have the name of a setting.

    Only the key of the chosen online service is kept: the other ones are left out.
    ``SettingsError`` if a line is refused, ``OSError`` if the file cannot be read.
    """
    content = _read(path)
    written = {} if content is None else _parse(content, path)
    values: dict[str, Setting] = {}
    for name in KNOWN_SETTINGS:  # the provider is the first one
        if name in KEYS.values() and name != _key_of(values.get(PROVIDER)):
            continue
        for source, found in ((ENVIRONMENT, environment), (SETTINGS_FILE, written)):
            value = found.get(name, "").strip()
            if value:
                values[name] = Setting(name, SecretStr(value), source)
                break
    return Settings(file_found=content is not None, values=values, path=path)


def _key_of(provider: Setting | None) -> str | None:
    return None if provider is None else KEYS.get(provider.value.get_secret_value())


def create_settings_file(path: Path) -> bool:
    """Creates the file with its notes. False if it exists already: it is never replaced."""
    return create_private_file(path, TEMPLATE)


def _read(path: Path) -> bytes | None:
    try:
        with path.open("rb") as file:
            keep_private(path)
            return file.read(MAX_BYTES + 1)
    except (FileNotFoundError, NotADirectoryError):
        return None


def _parse(content: bytes, path: Path) -> dict[str, str]:
    if len(content) > MAX_BYTES:
        raise SettingsError(f"Settings file {path}: larger than {MAX_BYTES // 1024} KiB.")
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise SettingsError(f"Settings file {path}: not in UTF-8. Save it in UTF-8.") from None
    values: dict[str, str] = {}
    lines: dict[str, int] = {}
    for number, line in enumerate(text.split("\n"), start=1):  # splitlines() knows other ends
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        where = f"Settings file {path}, line {number}"
        left, equals, right = line.partition("=")
        name = left.strip()
        if not equals:
            raise SettingsError(f"{where}: no = on this line. Write NAME=value.")
        if name not in KNOWN_SETTINGS:
            known = ", ".join(KNOWN_SETTINGS)
            raise SettingsError(f"{where}: unknown setting. Known settings: {known}.")
        if name in lines:
            raise SettingsError(
                f"{where}: this setting is already on line {lines[name]}. Keep only one of them."
            )
        lines[name] = number
        values[name] = _value(right, where)
    return values


def _value(written: str, where: str) -> str:
    """The value without its quotation marks and without the note that can follow it."""
    text = written.strip()
    if not text.startswith(('"', "'")):
        note = _NOTE.search(written)
        return written if note is None else written[: note.start()]
    end = text.find(text[0], 1)
    if end < 0:
        raise SettingsError(f"{where}: a quotation mark is not closed.")
    after = text[end + 1 :]
    if after and not (after[0].isspace() and after.lstrip().startswith("#")):
        raise SettingsError(
            f"{where}: text after the closing quotation mark. A note starts with a space and #."
        )
    return text[1:end]
