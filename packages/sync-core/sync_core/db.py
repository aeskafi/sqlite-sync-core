"""Thread-safe SQLite WAL database wrapper with strict transactional helpers."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .schema import apply_pragmas, run_migrations


class SyncDatabase:
    """Manages a SQLite connection configured for WAL mode and safe transactions."""

    def __init__(self, path: str | Path, auto_migrate: bool = True) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(
            self.path,
            check_same_thread=False,
            isolation_level=None,  # Explicit BEGIN/COMMIT/ROLLBACK control
        )
        self.conn.row_factory = sqlite3.Row
        self.pragmas = apply_pragmas(self.conn)
        self.schema_version = run_migrations(self.conn) if auto_migrate else 0

    @contextmanager
    def transaction(self, immediate: bool = True) -> Iterator[sqlite3.Connection]:
        """Run a block inside a single atomic SQLite transaction."""
        begin_sql = "BEGIN IMMEDIATE" if immediate else "BEGIN"
        with self._lock:
            self.conn.execute(begin_sql)
            try:
                yield self.conn
                self.conn.execute("COMMIT")
            except BaseException:
                if self.conn.in_transaction:
                    self.conn.execute("ROLLBACK")
                raise

    def execute(self, sql: str, params: tuple[object, ...] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self.conn.execute(sql, params)

    def query_all(self, sql: str, params: tuple[object, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self.conn.execute(sql, params).fetchall()

    def query_one(self, sql: str, params: tuple[object, ...] = ()) -> sqlite3.Row | None:
        with self._lock:
            return self.conn.execute(sql, params).fetchone()

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    def __enter__(self) -> "SyncDatabase":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()
