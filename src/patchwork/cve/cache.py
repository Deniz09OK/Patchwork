import sqlite3
import time
from pathlib import Path


class SQLiteCache:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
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
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload, fetched_at FROM responses WHERE source = ? AND key = ?",
                (source, key),
            ).fetchone()
        if row is None or time.time() - row[1] >= ttl_seconds:
            return None
        return str(row[0])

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
                (source, key, payload, time.time()),
            )

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path)
