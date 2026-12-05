from collections.abc import Iterable
from http.cookies import CookieError, SimpleCookie

from patchwork.models import CookieObservation
from patchwork.safety.client import TargetResponse


def collect_cookies(responses: Iterable[TargetResponse]) -> tuple[CookieObservation, ...]:
    observations: list[CookieObservation] = []
    for response in responses:
        for header in response.headers.get_list("set-cookie"):
            parsed = SimpleCookie()
            try:
                parsed.load(header)
            except CookieError:
                continue
            for morsel in parsed.values():
                observations.append(
                    CookieObservation(
                        name=morsel.key,
                        source_url=str(response.url),
                        domain=morsel["domain"] or None,
                        path=morsel["path"] or None,
                        secure=bool(morsel["secure"]),
                        http_only=bool(morsel["httponly"]),
                        same_site=morsel["samesite"].lower() or None,
                    )
                )
    return tuple(observations)
