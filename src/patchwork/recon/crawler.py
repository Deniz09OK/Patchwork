from collections import deque
from urllib.robotparser import RobotFileParser

import httpx

from patchwork.models import ReconObservation
from patchwork.recon.collector import ReconCollector
from patchwork.recon.html_parser import parse_html
from patchwork.safety.client import USER_AGENT, TargetClient
from patchwork.safety.errors import InvalidTargetError
from patchwork.safety.policy import origin


class BoundedCrawler:
    def __init__(self, client: TargetClient) -> None:
        self._client = client
        self._collector = ReconCollector(client)

    async def crawl(self, start_url: str) -> tuple[ReconObservation, ...]:
        start = self._client.transport.policy.validate_url(start_url)
        robots = await self._load_robots(start)
        queue = deque([(str(start), 0)])
        queued = {str(start)}
        observations: list[ReconObservation] = []

        while queue and len(observations) < self._client.limits.max_pages:
            url, depth = queue.popleft()
            if not robots.can_fetch(USER_AGENT, url):
                continue
            observation = await self._collector.collect(url)
            observations.append(observation)
            if depth >= self._client.limits.max_depth:
                continue

            for link in parse_html(observation.http.content).links:
                try:
                    candidate = httpx.URL(observation.http.url).join(link)
                    candidate = self._client.transport.policy.validate_url(candidate)
                except (InvalidTargetError, httpx.InvalidURL, TypeError, ValueError):
                    continue
                candidate = candidate.copy_with(fragment=None)
                if origin(start) != origin(candidate):
                    continue
                normalized = str(candidate)
                if normalized not in queued:
                    queued.add(normalized)
                    queue.append((normalized, depth + 1))
        return tuple(observations)

    async def _load_robots(self, start: httpx.URL) -> RobotFileParser:
        robots_url = start.copy_with(path="/robots.txt", query=None, fragment=None)
        response = await self._client.get(str(robots_url))
        robots = RobotFileParser(str(robots_url))
        if response.status_code in {401, 403}:
            robots.parse(["User-agent: *", "Disallow: /"])
        elif response.status_code >= 400:
            robots.parse([])
        else:
            robots.parse(response.content.decode("utf-8", errors="replace").splitlines())
        return robots
