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
