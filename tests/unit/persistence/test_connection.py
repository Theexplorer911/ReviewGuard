"""Unit tests for SQLite connection lifecycle and transactional management."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from reviewguard.persistence.connection import DatabaseManager, default_db_path


class TestDatabaseManager:
    def test_in_memory_connection(self):
        manager = DatabaseManager(":memory:")
        assert manager.is_memory is True

        with manager.transaction() as cursor:
            cursor.execute("CREATE TABLE test_table (id INTEGER PRIMARY KEY, val TEXT);")
            cursor.execute("INSERT INTO test_table (val) VALUES (?);", ("reviewguard",))

        with manager.readonly_cursor() as cursor:
            cursor.execute("SELECT val FROM test_table WHERE id = 1;")
            row = cursor.fetchone()
            assert row is not None
            assert row["val"] == "reviewguard"

        manager.close()

    def test_file_based_connection(self, tmp_path: Path):
        db_file = tmp_path / "custom" / "test.db"
        manager = DatabaseManager(db_file)
        assert manager.is_memory is False
        assert db_file.parent.exists()

        with manager.transaction() as cursor:
            cursor.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT);")
            cursor.execute("INSERT INTO kv VALUES ('a', '1');")

        # Verify persistent read
        with manager.readonly_cursor() as cursor:
            cursor.execute("SELECT v FROM kv WHERE k = 'a';")
            assert cursor.fetchone()["v"] == "1"

        manager.close()
        assert db_file.exists()

    def test_transaction_rollback_on_exception(self):
        manager = DatabaseManager(":memory:")
        with manager.transaction() as cursor:
            cursor.execute("CREATE TABLE items (id INTEGER PRIMARY KEY);")

        with pytest.raises(ValueError, match="intentional"):
            with manager.transaction() as cursor:
                cursor.execute("INSERT INTO items VALUES (1);")
                raise ValueError("intentional failure")

        with manager.readonly_cursor() as cursor:
            cursor.execute("SELECT COUNT(*) as cnt FROM items;")
            assert cursor.fetchone()["cnt"] == 0

        manager.close()

    def test_foreign_keys_pragmas_enforced(self):
        manager = DatabaseManager(":memory:")
        with manager.transaction() as cursor:
            cursor.execute("CREATE TABLE parent (id INTEGER PRIMARY KEY);")
            cursor.execute("CREATE TABLE child (id INTEGER PRIMARY KEY, pid INTEGER REFERENCES parent(id));")

        # Inserting a child without parent should fail foreign key check
        with pytest.raises(sqlite3.IntegrityError):
            with manager.transaction() as cursor:
                cursor.execute("INSERT INTO child VALUES (1, 999);")

        manager.close()

    def test_default_db_path_env_override(self, monkeypatch, tmp_path: Path):
        override_file = tmp_path / "env_db.sqlite"
        monkeypatch.setenv("REVIEWGUARD_DB_PATH", str(override_file))
        assert default_db_path() == override_file.resolve()

