"""Exécution des sondes actives pour la commande ``scan --mode active-safe``.

Seul module, avec ``safety/``, qui connaît le client de sondes : le scan passif ne l'atteint jamais.
Les sondes ne tournent que pour une preuve de propriété délivrée par la vérification ; elles se
connectent aux adresses épinglées par cette preuve. Chaque sonde produit un ``ProbeResult`` : une
sonde qui n'a pu ni être envoyée ni terminer, ou que l'arrêt a empêchée, est notée comme telle
(jamais « non exposée »). Les messages de problème sont des codes de la bibliothèque : aucun contenu
de la cible n'y figure.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from patchwork.config import ScanLimits
from patchwork.exposure.interpret import Outcome, ProbeResult, Reason, failed, interpret
from patchwork.safety.catalog import ProbeId
from patchwork.safety.errors import (
    ExpiredProofError,
    LongWaitError,
    NestedCompressionError,
    ProbesHaltedError,
    RepeatedConnectionError,
    RepeatedThrottleError,
    RequestBudgetError,
    ResponseTooSlowError,
    TargetSafetyError,
    TLSRefusedError,
)
from patchwork.safety.ownership import OwnershipProof
from patchwork.safety.probes import PROBE_FAILURES, ActiveProbeClient

# Their message is a fixed sentence, which names the cause: at most a duration is added to it.
_EXPLICIT_ERRORS = (LongWaitError, NestedCompressionError, ResponseTooSlowError, TLSRefusedError)


@dataclass(frozen=True, slots=True)
class ProbeRun:
    """Résultats des trois sondes, dans l'ordre du catalogue, et les problèmes rencontrés."""

    results: tuple[ProbeResult, ...]
    problems: tuple[str, ...]

    @property
    def exposed(self) -> tuple[ProbeResult, ...]:
        return tuple(item for item in self.results if item.outcome is Outcome.EXPOSED)

    @property
    def incomplete(self) -> bool:
        """Vrai si une sonde n'a pas de conclusion (exposée ou non exposée)."""
        return any(
            item.outcome not in {Outcome.EXPOSED, Outcome.NOT_EXPOSED} for item in self.results
        )


def _problem(error: BaseException) -> str:
    if isinstance(error, RequestBudgetError):
        return "request budget exhausted"
    if isinstance(error, ExpiredProofError):
        return "ownership proof expired"
    if isinstance(error, _EXPLICIT_ERRORS):
        return str(error).removesuffix(".")
    if isinstance(error, RepeatedThrottleError):
        return "rate limiting by the target (429 or 503)"
    if isinstance(error, RepeatedConnectionError):
        return "target unreachable (repeated errors)"
    if isinstance(error, TimeoutError):
        return "maximum scan duration exceeded"
    if isinstance(error, TargetSafetyError):
        return "request refused by the safety rules"
    return "network error"


async def run_probes(
    proof: OwnershipProof,
    *,
    allow_private: bool = False,
    limits: ScanLimits | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> ProbeRun:
    """Lance les trois sondes puis s'arrête proprement au premier incident."""
    try:
        client = ActiveProbeClient(proof, allow_private=allow_private, limits=limits, clock=clock)
    except (
        TargetSafetyError
    ) as error:  # preuve expirée ou adresse non autorisée : rien n'est envoyé
        return ProbeRun(
            tuple(failed(probe, Reason.NOT_RUN) for probe in ProbeId), (_problem(error),)
        )
    results: list[ProbeResult] = []
    problems: list[str] = []
    halted = False
    async with client:
        for probe in ProbeId:
            if halted:
                results.append(failed(probe, Reason.PROBES_HALTED))
                continue
            try:
                results.append(interpret(await client.probe(probe)))
            except (ProbesHaltedError, ExpiredProofError, RequestBudgetError) as error:
                reason = (
                    Reason.BUDGET_EXHAUSTED
                    if isinstance(error, RequestBudgetError)
                    else Reason.PROBES_HALTED
                )
                results.append(failed(probe, reason))
                problems.append(_problem(error))
                halted = True
            except PROBE_FAILURES as error:
                results.append(failed(probe, Reason.PROBE_FAILED))
                problems.append(_problem(error))
                halted = True
    return ProbeRun(tuple(results), tuple(problems))
