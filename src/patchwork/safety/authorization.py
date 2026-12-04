class AuthorizationError(PermissionError):
    pass


def require_authorization(i_am_authorized: bool) -> None:
    if not i_am_authorized:
        raise AuthorizationError(
            "Autorisation explicite requise. Utilisez --i-am-authorized uniquement "
            "si vous êtes propriétaire de la cible ou disposez d'une autorisation écrite."
        )
