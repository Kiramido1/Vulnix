"""Engine/session management, versioned migrations and backup."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import Connection, Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from vulnix.core.errors import VulnixError
from vulnix.database.models import Base


def utcnow() -> datetime:
    """Naive UTC timestamp (SQLite stores naive datetimes)."""
    return datetime.now(UTC).replace(tzinfo=None)


# -- migrations ------------------------------------------------------------------------------
def _m001_initial(conn: Connection) -> None:
    Base.metadata.create_all(conn)


def _columns(conn: Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(text(f"PRAGMA table_info({table})"))}


def _add_column(conn: Connection, table: str, column: str, ddl: str) -> None:
    # Guarded: a database created by a newer build's migration 1 already has the column.
    if column not in _columns(conn, table):
        conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}"))


def _m002_cveorg_and_sync_counters(conn: Connection) -> None:
    """CVE.org record table; per-run retrieved/skipped/invalid counters; rate-limit status per source."""
    conn.execute(text(
        "CREATE TABLE IF NOT EXISTS cve_org_records ("
        "cve_id VARCHAR(24) NOT NULL PRIMARY KEY, state VARCHAR(16) NOT NULL, date_updated VARCHAR(40), "
        "cna VARCHAR(128), data JSON NOT NULL, fetched_at DATETIME NOT NULL)"
    ))
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_cve_org_records_state ON cve_org_records (state)"))
    for column in ("retrieved", "skipped", "invalid"):
        _add_column(conn, "synchronization_history", column, "INTEGER NOT NULL DEFAULT 0")
    _add_column(conn, "intelligence_sources", "rate_limit", "JSON")


def _m003_ai_workflows(conn: Connection) -> None:
    """AI workflow state (resumable) and the audit trail of every AI action."""
    conn.execute(text(
        "CREATE TABLE IF NOT EXISTS ai_workflows ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, root VARCHAR(1024) NOT NULL, request TEXT, state VARCHAR(24) NOT NULL, "
        "ai_used BOOLEAN NOT NULL DEFAULT 0, model VARCHAR(64), scan_run_id INTEGER, data JSON NOT NULL, "
        "created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL)"
    ))
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_ai_workflows_root ON ai_workflows (root)"))
    conn.execute(text(
        "CREATE TABLE IF NOT EXISTS ai_events ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, workflow_id INTEGER NOT NULL REFERENCES ai_workflows(id) ON DELETE CASCADE, "
        "at DATETIME NOT NULL, kind VARCHAR(32) NOT NULL, detail JSON NOT NULL)"
    ))
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_ai_events_workflow ON ai_events (workflow_id)"))


# Append-only. Entries after the first are explicit, idempotent ALTER/CREATE statements, never create_all.
MIGRATIONS: list[tuple[int, str, Callable[[Connection], None]]] = [
    (1, "initial schema", _m001_initial),
    (2, "cve.org records, sync counters, rate-limit status", _m002_cveorg_and_sync_counters),
    (3, "ai workflows and ai audit events", _m003_ai_workflows),
]
SCHEMA_VERSION = MIGRATIONS[-1][0]


def current_version(conn: Connection) -> int:
    conn.execute(text("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY, name TEXT, applied_at TEXT)"))
    return conn.execute(text("SELECT COALESCE(MAX(version), 0) FROM schema_version")).scalar_one()


def migrate(engine: Engine, db_path: Path | None = None) -> list[int]:
    """Apply pending migrations, each in its own transaction. Returns the versions applied."""
    applied: list[int] = []
    with engine.begin() as conn:
        version = current_version(conn)
    if version > SCHEMA_VERSION:
        raise VulnixError(
            f"database schema v{version} is newer than this vulnix build (v{SCHEMA_VERSION}); upgrade vulnix"
        )
    pending = [m for m in MIGRATIONS if m[0] > version]
    if pending and version > 0 and db_path is not None and db_path.exists():
        backup_database(db_path, db_path.with_name(f"{db_path.name}.pre-v{pending[-1][0]}.bak"))
    for number, name, fn in pending:
        with engine.begin() as conn:
            fn(conn)
            conn.execute(
                text("INSERT INTO schema_version (version, name, applied_at) VALUES (:v, :n, :t)"),
                {"v": number, "n": name, "t": utcnow().isoformat()},
            )
        applied.append(number)
    return applied


def backup_database(src: Path, dest: Path) -> Path:
    """Consistent online backup using SQLite's backup API."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    source = sqlite3.connect(src)
    try:
        target = sqlite3.connect(dest)
        try:
            source.backup(target)
        finally:
            target.close()
    finally:
        source.close()
    return dest


@contextmanager
def _migration_lock(db_path: Path | None) -> Iterator[None]:
    """Exclusive inter-process lock held while migrations are checked/applied (no-op for in-memory)."""
    if db_path is None:
        yield
        return
    lock_path = db_path.with_name(db_path.name + ".lock")
    with open(lock_path, "a+b") as handle:
        if os.name == "nt":  # no fcntl on Windows: lock the first byte, waiting until it is free
            import msvcrt

            handle.seek(0)
            while True:
                try:
                    msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)  # retries for about ten seconds, then raises
                    break
                except OSError:
                    continue
            try:
                yield
            finally:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle, fcntl.LOCK_UN)


# -- engine ----------------------------------------------------------------------------------
class Database:
    def __init__(self, path: Path | str) -> None:
        self.path = None if str(path) == ":memory:" else Path(path)
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            url = f"sqlite:///{self.path}"
        else:
            url = "sqlite://"
        self.engine = create_engine(url, future=True)

        @event.listens_for(self.engine, "connect")
        def _pragmas(dbapi_conn, _record) -> None:
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=15000")
            cur.close()

        try:
            with _migration_lock(self.path):  # concurrent first runs must not race to create the schema
                migrate(self.engine, self.path)
        except VulnixError:
            raise
        except Exception as exc:
            raise VulnixError(f"cannot open database {self.path or ':memory:'}: {exc}") from exc
        self._factory = sessionmaker(self.engine, expire_on_commit=False, future=True)

    @contextmanager
    def session(self) -> Iterator[Session]:
        """Transactional scope: commit on success, roll back on any error."""
        sess = self._factory()
        try:
            yield sess
            sess.commit()
        except Exception:
            sess.rollback()
            raise
        finally:
            sess.close()

    def backup(self, dest: Path) -> Path:
        if self.path is None:
            raise VulnixError("cannot back up an in-memory database")
        return backup_database(self.path, dest)

    def integrity_ok(self) -> bool:
        with self.engine.connect() as conn:
            return conn.execute(text("PRAGMA integrity_check")).scalar_one() == "ok"

    def dispose(self) -> None:
        self.engine.dispose()
