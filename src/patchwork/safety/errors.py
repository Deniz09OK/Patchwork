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
