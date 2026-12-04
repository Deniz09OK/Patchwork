import pytest

from patchwork.cve.cache import SQLiteCache


def test_cache_stores_updates_and_expires_values(tmp_path) -> None:
    cache = SQLiteCache(tmp_path / "cache" / "responses.sqlite3")

    assert cache.get("nvd", "request", ttl_seconds=60) is None
    cache.set("nvd", "request", '{"value": 1}')
    assert cache.get("nvd", "request", ttl_seconds=60) == '{"value": 1}'
    assert cache.get("kev", "request", ttl_seconds=60) is None

    cache.set("nvd", "request", '{"value": 2}')
    assert cache.get("nvd", "request", ttl_seconds=60) == '{"value": 2}'
    assert cache.get("nvd", "request", ttl_seconds=0) is None


@pytest.mark.parametrize("ttl", [1, 60])
def test_cache_reopens_the_database(tmp_path, ttl: int) -> None:
    path = tmp_path / "cache.sqlite3"
    SQLiteCache(path).set("epss", "key", "payload")

    assert SQLiteCache(path).get("epss", "key", ttl_seconds=ttl) == "payload"
