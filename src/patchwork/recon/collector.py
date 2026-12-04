from patchwork.models import HttpObservation, ReconObservation
from patchwork.recon.cookies import collect_cookies
from patchwork.safety.client import TargetClient, TargetResponse


class ReconCollector:
    def __init__(self, client: TargetClient) -> None:
        self._client = client

    async def collect(self, url: str) -> ReconObservation:
        response = await self._client.get(url)
        return ReconObservation(
            http=_observe_http(response),
            cookies=collect_cookies((*response.history, response)),
        )


def _observe_http(response: TargetResponse) -> HttpObservation:
    headers = tuple(
        (name.lower(), value)
        for name, value in response.headers.multi_items()
        if name.lower() != "set-cookie"
    )
    return HttpObservation(
        url=str(response.url),
        status_code=response.status_code,
        headers=headers,
        content=response.content,
        redirect_urls=tuple(str(item.url) for item in response.history),
        tls=response.tls,
    )
