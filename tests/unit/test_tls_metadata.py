from datetime import UTC, datetime

import httpx
import pytest

from patchwork.config import ScanLimits
from patchwork.safety.client import TargetClient
from patchwork.safety.transport import extract_tls_metadata
from tests.fakes import FakeResolver, RecordingTransport

PUBLIC_IP = "93.184.216.34"
CERTIFICATE_DATES = {
    "notBefore": "Jan  2 03:04:05 2026 GMT",
    "notAfter": "Feb  3 04:05:06 2027 GMT",
}


class FakeStream:
    def __init__(self, ssl_object: object) -> None:
        self._ssl_object = ssl_object

    def get_extra_info(self, name: str) -> object:
        assert name == "ssl_object"
        return self._ssl_object


class FakeSSLObject:
    def __init__(
        self,
        *,
        protocol_version: str | None = "TLSv1.3",
        cipher: tuple[str, str, int] | None = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
        certificate: dict[str, object] | None = None,
    ) -> None:
        self._protocol_version = protocol_version
        self._cipher = cipher
        self._certificate = CERTIFICATE_DATES if certificate is None else certificate

    def version(self) -> str | None:
        return self._protocol_version

    def cipher(self) -> tuple[str, str, int] | None:
        return self._cipher

    def getpeercert(self, binary_form: bool = False) -> dict[str, object]:
        assert binary_form is False
        return self._certificate


def response_with_ssl(ssl_object: FakeSSLObject) -> httpx.Response:
    return httpx.Response(200, extensions={"network_stream": FakeStream(ssl_object)})


def test_tls_metadata_is_absent_without_a_network_stream() -> None:
    assert extract_tls_metadata(httpx.Response(200)) is None


def test_tls_metadata_is_absent_without_an_ssl_object() -> None:
    response = httpx.Response(200, extensions={"network_stream": FakeStream(object())})

    assert extract_tls_metadata(response) is None


@pytest.mark.parametrize(
    "ssl_object",
    [
        FakeSSLObject(protocol_version=None),
        FakeSSLObject(cipher=None),
    ],
)
def test_tls_metadata_requires_a_protocol_version_and_cipher(ssl_object: FakeSSLObject) -> None:
    assert extract_tls_metadata(response_with_ssl(ssl_object)) is None


def test_tls_metadata_reads_protocol_cipher_and_certificate_dates() -> None:
    metadata = extract_tls_metadata(response_with_ssl(FakeSSLObject()))

    assert metadata is not None
    assert metadata.protocol_version == "TLSv1.3"
    assert metadata.cipher_suite == "TLS_AES_256_GCM_SHA384"
    assert metadata.certificate_verified is True
    assert metadata.certificate_not_before == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    assert metadata.certificate_not_after == datetime(2027, 2, 3, 4, 5, 6, tzinfo=UTC)


def test_tls_metadata_tolerates_invalid_or_missing_certificate_dates() -> None:
    metadata = extract_tls_metadata(
        response_with_ssl(FakeSSLObject(certificate={"notBefore": "invalid", "notAfter": None}))
    )

    assert metadata is not None
    assert metadata.certificate_verified is True
    assert metadata.certificate_not_before is None
    assert metadata.certificate_not_after is None


def test_tls_metadata_marks_an_unverified_certificate() -> None:
    metadata = extract_tls_metadata(response_with_ssl(FakeSSLObject(certificate={})))

    assert metadata is not None
    assert metadata.certificate_verified is False
    assert metadata.certificate_not_before is None
    assert metadata.certificate_not_after is None


@pytest.mark.asyncio
async def test_target_client_propagates_tls_metadata() -> None:
    transport = RecordingTransport(lambda request: response_with_ssl(FakeSSLObject()))
    async with TargetClient(
        limits=ScanLimits(requests_per_second=10),
        resolver=FakeResolver((PUBLIC_IP,)),
        transport=transport,
    ) as client:
        response = await client.get("https://example.com")

    assert response.tls is not None
    assert response.tls.protocol_version == "TLSv1.3"
