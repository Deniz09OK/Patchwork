import pytest

from patchwork.safety.authorization import AuthorizationError, require_authorization


def test_authorization_is_accepted_when_explicitly_confirmed() -> None:
    require_authorization(True)


def test_authorization_is_refused_by_default() -> None:
    with pytest.raises(AuthorizationError, match="--i-am-authorized") as error:
        require_authorization(False)

    assert str(error.value) == (
        "Explicit authorization required. Use --i-am-authorized only "
        "if you own the target or have explicit written authorization."
    )
