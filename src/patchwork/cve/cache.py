import sqlite3
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class CacheEntry:
    payload: str
    fetched_at: float


class SQLiteCache:
    def __init__(
        self,
        path: str | Path,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.path = Path(path)
        self._clock = clock
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS responses (
                    source TEXT NOT NULL,
                    key TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    fetched_at REAL NOT NULL,
                    PRIMARY KEY (source, key)
                )
                """
            )

    def get(self, source: str, key: str, *, ttl_seconds: int) -> str | None:
        """Retourne uniquement une donnée fraîche, jamais une donnée périmée."""
        entry = self.get_entry(source, key)
        if entry is None or self._clock() - entry.fetched_at >= ttl_seconds:
            return None
        return entry.payload

    def get_entry(self, source: str, key: str) -> CacheEntry | None:
        """Retourne l'entrée même périmée ; l'appelant doit l'identifier comme telle."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload, fetched_at FROM responses WHERE source = ? AND key = ?",
                (source, key),
            ).fetchone()
        if row is None:
            return None
        return CacheEntry(payload=str(row[0]), fetched_at=float(row[1]))

    def set(self, source: str, key: str, payload: str) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO responses (source, key, payload, fetched_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(source, key) DO UPDATE SET
                    payload = excluded.payload,
                    fetched_at = excluded.fetched_at
                """,
                (source, key, payload, self._clock()),
            )

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        # `with sqlite3.connect()` valide la transaction mais ne ferme pas la connexion :
        # sous Windows le fichier resterait verrouillé et impossible à supprimer.
        connection = sqlite3.connect(self.path)
        try:
            with connection:
                yield connection
        finally:
            connection.close()
