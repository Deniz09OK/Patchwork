"""The AI programs of this computer that a setting can name. Only data: nothing is contacted."""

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
