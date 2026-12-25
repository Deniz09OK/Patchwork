import contextlib
import sqlite3

import pytest

from patchwork.cve.cache import SQLiteCache

# Horloge figée : aucun de ces tests ne dépend du temps réel (un runner lent ne peut pas expirer
# une entrée entre l'écriture et la lecture).
NOW = 1_000.0


def frozen() -> float:
    return NOW


def test_cache_stores_updates_and_expires_values(tmp_path) -> None:
    cache = SQLiteCache(tmp_path / "cache" / "responses.sqlite3", clock=frozen)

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
    now = [NOW]
    SQLiteCache(path, clock=lambda: now[0]).set("epss", "key", "payload")

    # Une nouvelle instance relit la base : l'entrée et sa date d'écriture ont survécu.
    now[0] += ttl - 0.5
    reopened = SQLiteCache(path, clock=lambda: now[0])
    assert reopened.get("epss", "key", ttl_seconds=ttl) == "payload"

    now[0] += 0.5
    assert reopened.get("epss", "key", ttl_seconds=ttl) is None
    entry = reopened.get_entry("epss", "key")
    assert entry is not None and entry.fetched_at == NOW


def test_cache_connections_are_closed_so_the_file_can_be_deleted(tmp_path) -> None:
    # Régression : sous Windows, une connexion non fermée verrouille le fichier (WinError 32).
    path = tmp_path / "cache.sqlite3"
    cache = SQLiteCache(path, clock=frozen)

    cache.set("nvd", "request", "payload")
    assert cache.get("nvd", "request", ttl_seconds=60) == "payload"
    assert cache.get_entry("nvd", "request") is not None
    assert cache.get("nvd", "absent", ttl_seconds=60) is None

    path.unlink()

    assert not path.exists()


def test_cache_get_never_returns_stale_data_but_get_entry_does(tmp_path) -> None:
    now = [1_000.0]
    cache = SQLiteCache(tmp_path / "cache.sqlite3", clock=lambda: now[0])
    cache.set("kev", "feed", "payload")

    now[0] += 59
    assert cache.get("kev", "feed", ttl_seconds=60) == "payload"

    now[0] += 1
    assert cache.get("kev", "feed", ttl_seconds=60) is None
    entry = cache.get_entry("kev", "feed")
    assert entry is not None
    assert entry.payload == "payload"
    assert entry.fetched_at == 1_000.0


def test_corrupted_cache_file_raises_a_sqlite_error(tmp_path) -> None:
    path = tmp_path / "cache.sqlite3"
    path.write_text("ceci n'est pas une base SQLite", encoding="utf-8")

    with pytest.raises(sqlite3.DatabaseError):
        SQLiteCache(path)


@pytest.mark.parametrize("date", ["yesterday", b"\x00", float("inf"), 1e18, -1e18], ids=str)
def test_an_entry_without_a_real_date_counts_as_absent(tmp_path, date: object) -> None:
    path = tmp_path / "cache.sqlite3"
    cache = SQLiteCache(path, clock=frozen)
    with contextlib.closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("INSERT INTO responses VALUES ('nvd', 'request', 'old', ?)", (date,))

    assert cache.get_entry("nvd", "request") is None
    assert cache.get("nvd", "request", ttl_seconds=60) is None

    cache.set("nvd", "request", "new")
    assert cache.get("nvd", "request", ttl_seconds=60) == "new"
