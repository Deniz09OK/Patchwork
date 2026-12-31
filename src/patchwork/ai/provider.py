"""Interface des fournisseurs d'IA et fournisseur désactivé (défaut).

Un fournisseur reçoit un ``Prompt`` déjà construit et renvoie le texte brut du modèle ; il ne voit
jamais la requête d'origine. La sortie n'est qu'une donnée non fiable : elle doit être validée par
``validate_output`` avant tout usage. Le fournisseur désactivé n'effectue aucun appel : ce module
n'importe aucune bibliothèque réseau (vérifié par un test).
"""

from typing import Literal, Protocol

from patchwork.ai.types import AIDisabledError, Prompt

ProviderKind = Literal["disabled", "local", "remote"]
LOCAL_TIMEOUT_SECONDS = 180.0  # the first answer also loads the model
ONLINE_TIMEOUT_SECONDS = 60.0


def time_limit(kind: ProviderKind) -> float:
    """The seconds that an AI has for one text, in a scan as in ``patchwork ai test``."""
    return ONLINE_TIMEOUT_SECONDS if kind == "remote" else LOCAL_TIMEOUT_SECONDS


class AIProvider(Protocol):
    """Contrat d'un fournisseur local (``openai_format.py``...) ou distant (``online.py``)."""

    name: str
    kind: ProviderKind

    async def generate(
        self, prompt: Prompt, *, max_output_bytes: int, timeout_seconds: float
    ) -> str: ...


class DisabledProvider:
    """Fournisseur par défaut : l'IA est désactivée, rien n'est envoyé nulle part."""

    name = "disabled"
    kind: ProviderKind = "disabled"

    async def generate(
        self, prompt: Prompt, *, max_output_bytes: int, timeout_seconds: float
    ) -> str:
        raise AIDisabledError("AI is disabled: no provider is called.")
