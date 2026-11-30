"""Engine/session management, versioned migrations and backup."""

from __future__ import annotations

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


# Append-only. Later entries must be explicit ALTER/CREATE statements, never create_all.
MIGRATIONS: list[tuple[int, str, Callable[[Connection], None]]] = [
    (1, "initial schema", _m001_initial),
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
        def _pragmas(dbapi_conn, _record) -> None:  # noqa: ANN001
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=15000")
            cur.close()

        try:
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
