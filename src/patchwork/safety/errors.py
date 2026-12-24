import httpx


class TargetSafetyError(Exception):
    pass


class InvalidTargetError(TargetSafetyError):
    pass


class UnsupportedMethodError(TargetSafetyError):
    pass


class NonPublicAddressError(TargetSafetyError):
    pass


class RedirectPolicyError(TargetSafetyError):
    pass


class RepeatedConnectionError(TargetSafetyError):
    pass


class RepeatedThrottleError(TargetSafetyError):
    pass


class ResponseTooLargeError(TargetSafetyError):
    pass


class RequestBudgetError(TargetSafetyError):
    pass


class InvalidProofError(TargetSafetyError):
    """La preuve de propriété n'est pas une capacité délivrée par la vérification."""


class ExpiredProofError(TargetSafetyError):
    pass


class UnknownProbeError(TargetSafetyError):
    pass


class ProbesHaltedError(TargetSafetyError):
    """Les sondes ont été arrêtées (limitation de débit, erreurs répétées, budget, durée)."""


# The text of these errors is never shown: when the HTTP library refuses a response, it quotes the
# line that it cannot read, for example the value of a cookie.
_SENTENCES: tuple[tuple[type[Exception], str], ...] = (
    (httpx.TimeoutException, "No answer in time"),
    (httpx.NetworkError, "The connection failed or was lost"),
    (httpx.RemoteProtocolError, "The HTTP response is invalid or incomplete"),
    (httpx.DecodingError, "The body of the response cannot be decompressed"),
)


def describe_error(error: Exception) -> str:
    """The message to show for a request that failed: it never quotes a response."""
    if isinstance(error, TargetSafetyError):
        return str(error)  # written by Patchwork
    if isinstance(error, TimeoutError):
        return "The maximum scan duration is exceeded."  # asyncio gives no text
    sentences = (text for kind, text in _SENTENCES if isinstance(error, kind))
    return f"{next(sentences, 'Unexpected error')} ({type(error).__name__})."
