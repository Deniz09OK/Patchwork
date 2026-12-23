class AuthorizationError(PermissionError):
    pass


def require_authorization(i_am_authorized: bool) -> None:
    if not i_am_authorized:
        raise AuthorizationError(
            "Explicit authorization required. Use --i-am-authorized only "
            "if you own the target or have explicit written authorization."
        )
