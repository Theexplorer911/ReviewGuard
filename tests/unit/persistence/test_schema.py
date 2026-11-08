"""Unit tests for SQLite schema creation and migration management."""

from __future__ import annotations

from reviewguard.persistence.connection import DatabaseManager
from reviewguard.persistence.schema import CURRENT_SCHEMA_VERSION, ensure_schema


class TestSchema:
    def test_ensure_schema_creates_tables(self):
        db = DatabaseManager(":memory:")
        ensure_schema(db)

        expected_tables = {
            "schema_migrations",
            "scans",
            "reports",
            "report_findings",
            "report_diffs",
            "user_feedback",
        }

        with db.readonly_cursor() as cursor:
            cursor.execute("SELECT name FROM sqlite_master WHERE type = 'table';")
            tables = {row["name"] for row in cursor.fetchall()}

        for table in expected_tables:
            assert table in tables, f"Expected table {table} not found in database schema"

        # Check migration version recorded
        with db.readonly_cursor() as cursor:
            cursor.execute("SELECT MAX(version) as max_v FROM schema_migrations;")
            max_v = cursor.fetchone()["max_v"]
            assert max_v == CURRENT_SCHEMA_VERSION

        db.close()

    def test_ensure_schema_is_idempotent(self):
        db = DatabaseManager(":memory:")
        ensure_schema(db)
        # Calling ensure_schema a second time should not fail or duplicate migrations
        ensure_schema(db)

        with db.readonly_cursor() as cursor:
            cursor.execute("SELECT COUNT(*) as cnt FROM schema_migrations;")
            cnt = cursor.fetchone()["cnt"]
            assert cnt == 1

        db.close()

