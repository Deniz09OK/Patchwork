class AuthorizationError(PermissionError):
    pass


def require_authorization(i_am_authorized: bool) -> None:
    if not i_am_authorized:
        raise AuthorizationError(
            "Explicit authorization is required. Use --i-am-authorized for each scan only "
            "when you own the target or have explicit written authorization."
        )
