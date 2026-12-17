import httpx


class PublicDataError(httpx.HTTPError):
    """Échec d'une source publique (NVD, CISA KEV, FIRST EPSS)."""

    def __init__(self, message: str, *, source: str) -> None:
        super().__init__(message)
        self.source = source


class IncompleteDataError(PublicDataError):
    """La source a répondu, mais le résultat est incomplet ou incohérent (pagination NVD).

    C'est une panne de la source pour ce composant : il reste « non évalué », mais le rapport peut
    dire pourquoi (résultat incomplet) plutôt que d'accuser une source injoignable.
    """
