"""Interface des fournisseurs d'IA et fournisseur désactivé (défaut).

Un fournisseur reçoit un ``Prompt`` déjà construit et renvoie le texte brut du modèle ; il ne voit
jamais la requête d'origine. La sortie n'est qu'une donnée non fiable : elle doit être validée par
``validate_output`` avant tout usage. Le fournisseur désactivé n'effectue aucun appel : ce module
n'importe aucune bibliothèque réseau (vérifié par un test).
"""

from typing import Literal, Protocol

from patchwork.ai.types import AIDisabledError, Prompt

ProviderKind = Literal["disabled", "local", "remote"]


class AIProvider(Protocol):
    """Contrat d'un fournisseur local ou distant (adaptateurs dans les PR suivantes)."""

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
        raise AIDisabledError("L'IA est désactivée : aucun fournisseur n'est appelé.")
