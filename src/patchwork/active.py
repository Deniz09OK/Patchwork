"""Exécution des sondes actives pour la commande ``scan --mode active-safe``.

Seul module, avec ``safety/``, qui connaît le client de sondes : le scan passif ne l'atteint jamais.
Les sondes ne tournent que pour une preuve de propriété délivrée par la vérification ; elles se
connectent aux adresses épinglées par cette preuve. Chaque sonde produit un ``ProbeResult`` : une
sonde qui n'a pu ni être envoyée ni terminer, ou que l'arrêt a empêchée, est notée comme telle
(jamais « non exposée »). Les messages de problème sont des codes de la bibliothèque : aucun contenu
de la cible n'y figure.
"""

from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from patchwork.config import ScanLimits
from patchwork.exposure.interpret import Outcome, ProbeResult, Reason, failed, interpret
from patchwork.models import Confidence
from patchwork.safety.catalog import ProbeId, ProbeResponse
from patchwork.safety.client import REDIRECT_STATUSES
from patchwork.safety.errors import (
    ExpiredProofError,
    LongWaitError,
    ProbesHaltedError,
    RepeatedConnectionError,
    RepeatedThrottleError,
    RequestBudgetError,
    ResponseTooSlowError,
    TargetSafetyError,
    TLSRefusedError,
    UnreadCompressionError,
)
from patchwork.safety.ownership import Origin, OwnershipProof
from patchwork.safety.probes import PROBE_FAILURES, ActiveProbeClient
from patchwork.safety.verification import home_leads_to_another_page

# Their message is a fixed sentence, which names the cause: at most a duration is added to it.
_EXPLICIT_ERRORS = (LongWaitError, ResponseTooSlowError, TLSRefusedError, UnreadCompressionError)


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


def _interpret(response: ProbeResponse, origin: Origin) -> ProbeResult:
    """The result of a response. A redirect has a conclusion in one case: ``/`` leads to another
    page of the site, for example to a login page. This address then gives no listing.
    """
    result = interpret(response)
    if (
        response.probe_id is ProbeId.DIRECTORY_LISTING
        and response.status_code in REDIRECT_STATUSES
        and home_leads_to_another_page(origin, response.headers.get("location"))
    ):
        return replace(
            result,
            outcome=Outcome.NOT_EXPOSED,
            confidence=Confidence.POSSIBLE,
            reason=Reason.SIGNATURE_ABSENT,
        )
    return result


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
                results.append(_interpret(await client.probe(probe), proof.origin))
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
