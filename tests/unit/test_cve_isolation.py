"""Les clients CVE ne contactent que les sources publiques, jamais la cible scannée."""

import ast
from pathlib import Path

import httpx
import pytest

import patchwork.cve
from patchwork.cve.cache import SQLiteCache
from patchwork.cve.enrichment import EPSSClient, KEVClient
from patchwork.cve.http import PublicDataClient
from patchwork.cve.nvd import NVDClient
from patchwork.cve.service import CVEService
from patchwork.models import Component, Confidence
from tests.fakes import RecordingSleeper, RecordingTransport

PUBLIC_HOSTS = {"services.nvd.nist.gov", "www.cisa.gov", "api.first.org"}
CVE_PACKAGE = Path(patchwork.cve.__file__).parent


def imported_modules(path: Path) -> set[str]:
    modules: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


@pytest.mark.parametrize("path", sorted(CVE_PACKAGE.glob("*.py")), ids=lambda path: path.name)
def test_cve_modules_do_not_import_the_target_facing_layers(path: Path) -> None:
    forbidden = {"patchwork.safety", "patchwork.recon"}

    for module in imported_modules(path):
        assert not any(module == name or module.startswith(f"{name}.") for name in forbidden)


def test_every_public_client_has_a_fixed_https_public_origin() -> None:
    clients = PublicDataClient.__subclasses__()

    assert {client.source for client in clients} == {"nvd", "kev", "epss"}
    for client in clients:
        url = httpx.URL(client.origin)
        assert url.scheme == "https"
        assert url.host in PUBLIC_HOSTS


@pytest.mark.asyncio
async def test_a_full_assessment_only_talks_to_public_sources(tmp_path) -> None:
    hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        hosts.append(request.url.host)
        if request.url.host == "services.nvd.nist.gov":
            return httpx.Response(200, json={"vulnerabilities": []})
        if request.url.host == "www.cisa.gov":
            return httpx.Response(200, json={"vulnerabilities": []})
        return httpx.Response(200, json={"data": []})

    transport = RecordingTransport(handler)
    cache = SQLiteCache(tmp_path / "cache.sqlite3")
    options = {"sleeper": RecordingSleeper(), "transport": transport}
    service = CVEService(
        NVDClient(cache, **options), KEVClient(cache, **options), EPSSClient(cache, **options)
    )
    # Le nom d'hôte et l'URL de la cible ne figurent jamais dans les requêtes : seuls le produit
    # et la version détectés sont transmis.
    component = Component("nginx", "1.18.0", (), Confidence.PROBABLE)

    await service.assess([component])

    assert set(hosts) <= PUBLIC_HOSTS
    assert "services.nvd.nist.gov" in hosts
    assert all("lab.test" not in str(request.url) for request in transport.requests)


@pytest.mark.asyncio
async def test_a_redirect_towards_another_host_is_never_followed(tmp_path) -> None:
    transport = RecordingTransport(
        lambda request: httpx.Response(302, headers={"Location": "http://127.0.0.1:8080/"})
    )
    client = KEVClient(
        SQLiteCache(tmp_path / "cache.sqlite3"), transport=transport, sleeper=RecordingSleeper()
    )

    with pytest.raises(httpx.HTTPError):
        await client.known_exploited()

    assert {request.url.host for request in transport.requests} == {"www.cisa.gov"}
    await client.aclose()
