import ssl

import httpx


class TargetSafetyError(Exception):
    pass


class InvalidTargetError(TargetSafetyError):
    pass


class UnsupportedMethodError(TargetSafetyError):
    pass


class NonPublicAddressError(TargetSafetyError):
    pass


class AlwaysBlockedAddressError(NonPublicAddressError):
    """An address that ``--allow-private`` does not unlock. The message says so."""


class RedirectPolicyError(TargetSafetyError):
    pass


class OtherOriginError(RedirectPolicyError):
    """A redirect to another origin. The message gives this origin, to scan it instead."""


class RepeatedConnectionError(TargetSafetyError):
    pass


class TLSRefusedError(TargetSafetyError):
    """The TLS connection is refused, for a reason that another attempt would not change."""


class RepeatedThrottleError(TargetSafetyError):
    pass


class LongWaitError(RepeatedThrottleError):
    """The target asks for a longer wait than Patchwork accepts. The message gives this wait."""


class ResponseTooLargeError(TargetSafetyError):
    pass


class ResponseTooSlowError(TargetSafetyError):
    """The response is still incomplete at the end of the time given to one request."""


class UnreadCompressionError(TargetSafetyError):
    """The body is compressed in a way that Patchwork does not read. The message names it."""


class NestedCompressionError(UnreadCompressionError):
    """The body is compressed more than once: Patchwork only reads one compression."""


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


# For a certificate, OpenSSL gives the number of the first reason to refuse it. For another failure
# of the handshake, Python gives a name, or None if it does not know this failure: the fixed text of
# OpenSSL is then compared, and never shown. No text comes from the certificate.
_UNKNOWN_AUTHORITY = (
    "The certificate of the target comes from an unknown authority, or its chain is incomplete."
)
_CERTIFICATE_REFUSALS = {
    2: _UNKNOWN_AUTHORITY,  # unable to get issuer certificate
    9: "The certificate of the target is not valid yet.",
    10: "The certificate of the target has expired.",
    18: "The certificate of the target is self-signed.",
    19: _UNKNOWN_AUTHORITY,  # self-signed certificate in certificate chain
    20: _UNKNOWN_AUTHORITY,  # unable to get local issuer certificate
    21: _UNKNOWN_AUTHORITY,  # unable to verify the first certificate
    62: "The certificate of the target does not cover this host name.",
    64: "The certificate of the target does not cover this IP address.",
}
_OTHER_REFUSAL = "The certificate of the target was refused."
_NO_COMMON_VERSION = (
    "The target and Patchwork have no TLS version in common: TLS 1.2 or later is needed."
)
_NOT_TLS = (
    "The target did not answer with valid TLS on this port: its address may start with http://."
)
_REFUSED_BY_THE_TARGET = (
    "The target refused the TLS connection: no common cipher suite, or a client certificate is "
    "required."
)
_HANDSHAKE_REFUSALS = {
    "TLSV1_ALERT_PROTOCOL_VERSION": _NO_COMMON_VERSION,  # said by the target
    "UNSUPPORTED_PROTOCOL": _NO_COMMON_VERSION,  # said by Python
    "WRONG_VERSION_NUMBER": _NOT_TLS,
    # The name of an HTTP answer with the versions 3.2 to 3.6 of OpenSSL published before April
    # 2026, such as the one of Ubuntu 26.04: they read the length of a record before its version.
    # It is a general name: a damaged TLS answer has it too.
    "RECORD_LAYER_FAILURE": _NOT_TLS,
    "SSLV3_ALERT_HANDSHAKE_FAILURE": _REFUSED_BY_THE_TARGET,
    "TLS_ALERT_HANDSHAKE_FAILURE": _REFUSED_BY_THE_TARGET,  # the same failure since OpenSSL 4
    "TLSV13_ALERT_CERTIFICATE_REQUIRED": "The target requires a client certificate.",
}
_RECORD_LAYER_FAILURE_TEXT = "record layer failure"  # Python 3.12 and 3.13 have no name for it


def tls_refusal(error: BaseException | None) -> TLSRefusedError | None:
    """The refusal behind an error of httpx, or None if another attempt could succeed.

    A connection that is cut has a name too, but it is not in the list: it can be tried again.
    """
    while error is not None:
        sentence = None
        if isinstance(error, ssl.SSLCertVerificationError):
            sentence = _CERTIFICATE_REFUSALS.get(error.verify_code, _OTHER_REFUSAL)
        elif isinstance(error, ssl.SSLError):
            sentence = _HANDSHAKE_REFUSALS.get(error.reason)
            if error.reason is None and _RECORD_LAYER_FAILURE_TEXT in str(error):
                sentence = _NOT_TLS
        if sentence is not None:
            return TLSRefusedError(sentence)
        error = error.__cause__ or error.__context__  # httpcore raises its error "from None"
    return None


def describe_error(error: Exception) -> str:
    """The message to show for a request that failed: it never quotes a response."""
    if isinstance(error, TargetSafetyError):
        return str(error)  # written by Patchwork
    if isinstance(error, TimeoutError):
        return "The maximum scan duration is exceeded."  # asyncio gives no text
    sentences = (text for kind, text in _SENTENCES if isinstance(error, kind))
    return f"{next(sentences, 'Unexpected error')} ({type(error).__name__})."
