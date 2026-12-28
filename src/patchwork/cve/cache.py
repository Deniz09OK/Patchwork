import sqlite3
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from patchwork.local_files import create_private_folder, keep_private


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
        create_private_folder(self.path.parent)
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
        """Retourne uniquement une donnée fraîche, jamais une donnée périmée.

        A date in the future comes from a clock that was wrong: the age of the entry is unknown.
        """
        entry = self.get_entry(source, key)
        if entry is None or not 0 <= self._clock() - entry.fetched_at < ttl_seconds:
            return None
        return entry.payload

    def get_entry(self, source: str, key: str) -> CacheEntry | None:
        """Retourne l'entrée même périmée ; l'appelant doit l'identifier comme telle.

        Une entrée sans vraie date compte comme absente : son âge est inconnu.
        """
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload, fetched_at FROM responses WHERE source = ? AND key = ?",
                (source, key),
            ).fetchone()
        if row is None:
            return None
        try:
            fetched_at = float(row[1])
            datetime.fromtimestamp(fetched_at, UTC)  # the report shows this date
        except (TypeError, ValueError, OverflowError, OSError):
            return None
        return CacheEntry(payload=str(row[0]), fetched_at=fetched_at)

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
            keep_private(self.path)
            with connection:
                yield connection
        finally:
            connection.close()
