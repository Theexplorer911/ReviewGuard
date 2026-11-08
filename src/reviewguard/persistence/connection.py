"""SQLite connection lifecycle and transactional context management."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path


def default_db_path() -> Path:
    """Return the default SQLite database path in user home directory, falling back safely."""
    override = os.environ.get("REVIEWGUARD_DB_PATH")
    if override:
        return Path(override).expanduser().resolve()

    home_dir = Path.home() / ".reviewguard"
    try:
        home_dir.mkdir(parents=True, exist_ok=True)
        return (home_dir / "reviewguard.db").resolve()
    except OSError:
        # Fall back to local directory when home directory is restricted (e.g. sandbox, container)
        local_dir = Path.cwd() / ".reviewguard"
        try:
            local_dir.mkdir(parents=True, exist_ok=True)
            return (local_dir / "reviewguard.db").resolve()
        except OSError:
            import tempfile
            return (Path(tempfile.gettempdir()) / "reviewguard" / "reviewguard.db").resolve()


class DatabaseManager:
    """Manages SQLite connections, pragmas, and transactional contexts."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        if db_path is None:
            self.db_path = default_db_path()
            self.is_memory = False
        elif str(db_path) == ":memory:":
            self.db_path = Path(":memory:")
            self.is_memory = True
        else:
            self.db_path = Path(db_path).expanduser().resolve()
            self.is_memory = False

        self._shared_memory_conn: sqlite3.Connection | None = None
        if self.is_memory:
            # Keep a persistent connection alive for in-memory DB across calls
            self._shared_memory_conn = self._create_raw_connection()
        else:
            self._ensure_dir_and_permissions()

    def _ensure_dir_and_permissions(self) -> None:
        if self.is_memory:
            return
        parent = self.db_path.parent
        try:
            parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        # Apply restricted permissions if POSIX
        if hasattr(os, "chmod") and os.name != "nt":
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass

    def _create_raw_connection(self) -> sqlite3.Connection:
        self._ensure_dir_and_permissions()
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=5.0,
            check_same_thread=False,
            isolation_level=None,  # Autocommit mode; we manage explicit transactions
        )
        conn.row_factory = sqlite3.Row

        # Apply strict pragmas
        cursor = conn.cursor()
        cursor.execute("PRAGMA foreign_keys = ON;")
        cursor.execute("PRAGMA busy_timeout = 5000;")
        if not self.is_memory:
            cursor.execute("PRAGMA journal_mode = WAL;")
            cursor.execute("PRAGMA synchronous = NORMAL;")
        cursor.close()

        # Restrict file permissions if newly created and POSIX
        if not self.is_memory and hasattr(os, "chmod") and os.name != "nt":
            try:
                if self.db_path.exists():
                    os.chmod(self.db_path, 0o600)
            except OSError:
                pass

        return conn

    def get_connection(self) -> sqlite3.Connection:
        """Obtain an active connection configured with pragmas."""
        if self.is_memory and self._shared_memory_conn is not None:
            return self._shared_memory_conn
        return self._create_raw_connection()

    @contextmanager
    def transaction(self) -> Generator[sqlite3.Cursor, None, None]:
        """Context manager providing an atomic BEGIN IMMEDIATE transaction."""
        conn = self.get_connection()
        cursor = conn.cursor()
        if not conn.in_transaction:
            cursor.execute("BEGIN IMMEDIATE;")
        try:
            yield cursor
            if conn.in_transaction:
                cursor.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                cursor.execute("ROLLBACK;")
            raise
        finally:
            cursor.close()
            if not self.is_memory:
                conn.close()

    @contextmanager
    def readonly_cursor(self) -> Generator[sqlite3.Cursor, None, None]:
        """Context manager providing a read-only query cursor."""
        conn = self.get_connection()
        cursor = conn.cursor()
        try:
            yield cursor
        finally:
            cursor.close()
            if not self.is_memory:
                conn.close()

    def close(self) -> None:
        """Close shared memory connection if open."""
        if self._shared_memory_conn is not None:
            try:
                self._shared_memory_conn.close()
            except Exception:
                pass
            self._shared_memory_conn = None
