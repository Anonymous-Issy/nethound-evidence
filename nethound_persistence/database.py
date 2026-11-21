"""Connection lifecycle and atomic migration bootstrap."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .migrations import MIGRATIONS
from .serialization import datetime_to_db


class V4Database:
    def __init__(self, path: Path, *, application_version="4.0", busy_timeout_ms=5000):
        self.path = Path(path)
        self.application_version = application_version
        self.busy_timeout_ms = busy_timeout_ms

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute(f"PRAGMA busy_timeout = {int(self.busy_timeout_ms)}")
        return conn

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = self.connect()
        try:
            mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]
            if str(mode).lower() != "wal":
                raise RuntimeError(f"failed to enable WAL mode: {mode}")
            names = {r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )}
            book = {"schema_metadata", "schema_migrations"}
            if not names.intersection(book):
                if names:
                    raise RuntimeError("refusing to initialize an unrecognized non-empty database")
                self._bootstrap(conn)
                self._verify_and_migrate(conn)
            elif not book.issubset(names):
                raise RuntimeError("incomplete schema bookkeeping tables")
            else:
                self._verify_and_migrate(conn)
        finally:
            conn.close()

    def _bootstrap(self, conn):
        migration = MIGRATIONS[0]
        now = datetime_to_db(datetime.now(timezone.utc))
        try:
            conn.execute("BEGIN IMMEDIATE")
            for statement in migration.statements:
                conn.execute(statement)
            conn.execute(
                "INSERT INTO schema_metadata VALUES(1,?,?,?)",
                (migration.version, now, self.application_version),
            )
            conn.execute(
                "INSERT INTO schema_migrations VALUES(?,?,?,?)",
                (migration.version, migration.name, migration.checksum, now),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    def _verify_and_migrate(self, conn):
        current = conn.execute(
            "SELECT schema_version FROM schema_metadata WHERE metadata_id=1"
        ).fetchone()
        if current is None:
            raise RuntimeError("missing schema version")
        current_version = current[0]
        supported_version = MIGRATIONS[-1].version
        if current_version > supported_version:
            raise RuntimeError("unsupported or missing schema version")
        expected_versions = list(range(1, supported_version + 1))
        if [migration.version for migration in MIGRATIONS] != expected_versions:
            raise RuntimeError("migrations must be contiguous and ordered")
        for migration in MIGRATIONS[:current_version]:
            row = conn.execute(
                "SELECT migration_hash FROM schema_migrations WHERE migration_version=?",
                (migration.version,),
            ).fetchone()
            if row is None or row[0] != migration.checksum:
                raise RuntimeError("migration checksum mismatch")
        for migration in MIGRATIONS[current_version:]:
            now = datetime_to_db(datetime.now(timezone.utc))
            try:
                conn.execute("BEGIN IMMEDIATE")
                for statement in migration.statements:
                    conn.execute(statement)
                conn.execute(
                    "INSERT INTO schema_migrations VALUES(?,?,?,?)",
                    (migration.version, migration.name, migration.checksum, now),
                )
                conn.execute(
                    "UPDATE schema_metadata SET schema_version=? WHERE metadata_id=1",
                    (migration.version,),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    @contextmanager
    def transaction(self):
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def schema_version(self) -> int:
        conn = self.connect()
        try:
            return conn.execute(
                "SELECT schema_version FROM schema_metadata WHERE metadata_id=1"
            ).fetchone()[0]
        finally:
            conn.close()
