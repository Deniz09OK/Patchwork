import httpx


class PublicDataError(httpx.HTTPError):
    """Échec d'une source publique (NVD, CISA KEV, FIRST EPSS)."""

    def __init__(self, message: str, *, source: str) -> None:
        super().__init__(message)
        self.source = source
