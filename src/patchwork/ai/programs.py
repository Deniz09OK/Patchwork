"""The AIs that a setting can name: the programs of this computer and the online services.

Only data: nothing is contacted. The name of the key of each service is in ``settings.py``.
"""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Program:
    """A program that runs a model on this computer."""

    name: str  # value of the setting, also written in the report
    label: str
    port: int  # when the address has none
    path: str  # added when the address has none; empty if the address cannot have one
    start: str  # how to start its server
    has_default_address: bool = True

    @property
    def default_url(self) -> str | None:
        return f"http://127.0.0.1:{self.port}{self.path}" if self.has_default_address else None


OLLAMA = Program("ollama", "Ollama", 11434, "", "open the Ollama application, or run: ollama serve")
_PROGRAMS = (
    OLLAMA,
    Program(
        "lmstudio",
        "LM Studio",
        1234,
        "/v1",
        'in the Developer tab, click "Start server", or run: lms server start',
    ),
    Program(
        "docker",
        "Docker Model Runner",
        12434,
        "/engines/v1",
        'in the settings of Docker Desktop, turn on "Enable host-side TCP support"',
    ),
    Program("llamacpp", "llama.cpp", 9931, "/v1", "run: llama-server -m model.gguf"),
    Program("vllm", "vLLM", 8000, "/v1", "run: vllm serve <model>"),
    Program(
        "other",
        "Other program",
        80,
        "/v1",
        "start the server of your program",
        has_default_address=False,
    ),
)
PROGRAMS = {program.name: program for program in _PROGRAMS}


@dataclass(frozen=True, slots=True)
class Service:
    """An online service with the format of OpenAI, that the user has an account for."""

    name: str  # value of the setting, also written in the report
    label: str
    default_url: str | None  # the only address of a known service: no setting changes it
    keys_page: str | None = None
    models_page: str | None = None
    suggested: str | None = None  # from its documentation: shown only if the service lists it
    privacy_page: str | None = None
    length_field: str = "max_completion_tokens"
    reasoning_effort: str = "none"
    refuses_storage: bool = False  # sends store=false
    public_list: bool = False  # gives the names of its models even with a wrong key


_SERVICES = (
    Service(
        "groq",
        "Groq",
        "https://api.groq.com/openai/v1",
        "https://console.groq.com/keys",
        "https://console.groq.com/docs/models",
        "openai/gpt-oss-120b",
        reasoning_effort="low",  # its GPT-OSS models do not know "none"
    ),
    Service(
        "mistral",
        "Mistral",
        "https://api.mistral.ai/v1",
        "https://console.mistral.ai/api-keys",
        "https://docs.mistral.ai/models",
        "mistral-small-latest",
        length_field="max_tokens",
    ),
    Service(
        "openrouter",
        "OpenRouter",
        "https://openrouter.ai/api/v1",
        "https://openrouter.ai/settings/keys",
        "https://openrouter.ai/models",
        "openrouter/free",  # the service chooses a free model that accepts the request
        privacy_page="https://openrouter.ai/settings/privacy",
        public_list=True,
    ),
    Service(
        "scaleway",
        "Scaleway",
        "https://api.scaleway.ai/v1",
        "https://console.scaleway.com/iam/api-keys",
        "https://www.scaleway.com/en/docs/generative-apis/model-capabilities/supported-models/",
        "mistral-small-3.2-24b-instruct-2506",
    ),
    Service(
        "ovhcloud",
        "OVHcloud",
        "https://oai.endpoints.kepler.ai.cloud.ovh.net/v1",
        "https://www.ovhcloud.com/en/public-cloud/ai-endpoints/",
        "https://www.ovhcloud.com/en/public-cloud/ai-endpoints/catalog/",
        "Mistral-Small-3.2-24B-Instruct-2506",
        public_list=True,
    ),
    Service(
        "openai",
        "OpenAI",
        "https://api.openai.com/v1",
        "https://platform.openai.com/api-keys",
        "https://developers.openai.com/api/docs/models",
        "gpt-6-luna",
        refuses_storage=True,
    ),
    Service("other-online", "Other online service", None, length_field="max_tokens"),
)
SERVICES = {service.name: service for service in _SERVICES}
