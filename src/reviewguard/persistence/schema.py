"""SQLite schema definitions, migrations, and initialization."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from reviewguard.persistence.connection import DatabaseManager

logger = logging.getLogger(__name__)

CURRENT_SCHEMA_VERSION = 1

MIGRATION_V1 = """
-- Migration v1: Initial ReviewGuard Persistence Schema

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL,
    description TEXT NOT NULL
);

-- Scans table
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    artifact_sha256 TEXT NOT NULL,
    artifact_name TEXT NOT NULL,
    artifact_kind TEXT NOT NULL,
    platform TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    scanner_version TEXT NOT NULL,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    raw_scan_result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_artifact ON scans(artifact_sha256);
CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans(scanned_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_platform ON scans(platform);

-- Reports table
CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    generated_at TEXT NOT NULL,
    report_schema_version TEXT NOT NULL,
    scanner_version TEXT NOT NULL,
    policy_bundle_version TEXT NOT NULL,
    platform TEXT NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    artifact_name TEXT NOT NULL,
    status TEXT NOT NULL,
    integrity_hash TEXT NOT NULL,
    total_findings INTEGER NOT NULL DEFAULT 0,
    confirmed_findings INTEGER NOT NULL DEFAULT 0,
    potential_findings INTEGER NOT NULL DEFAULT 0,
    inconclusive_findings INTEGER NOT NULL DEFAULT 0,
    has_critical_findings INTEGER NOT NULL DEFAULT 0,
    canonical_report_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reports_scan_id ON reports(scan_id);
CREATE INDEX IF NOT EXISTS idx_reports_artifact ON reports(artifact_sha256);
CREATE INDEX IF NOT EXISTS idx_reports_generated_at ON reports(generated_at DESC);
CREATE INDEX IF NOT EXISTS idx_reports_platform ON reports(platform);

-- Denormalized Finding Index
CREATE TABLE IF NOT EXISTS report_findings (
    id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL REFERENCES reports(report_id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_report_id ON report_findings(report_id);
CREATE INDEX IF NOT EXISTS idx_findings_rule_id ON report_findings(rule_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON report_findings(severity);

-- Historical Report Diffs Cache
CREATE TABLE IF NOT EXISTS report_diffs (
    diff_id TEXT PRIMARY KEY,
    base_report_id TEXT NOT NULL REFERENCES reports(report_id) ON DELETE CASCADE,
    candidate_report_id TEXT NOT NULL REFERENCES reports(report_id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    resolved_count INTEGER NOT NULL,
    new_count INTEGER NOT NULL,
    persistent_count INTEGER NOT NULL,
    mutated_count INTEGER NOT NULL,
    canonical_diff_json TEXT NOT NULL,
    UNIQUE(base_report_id, candidate_report_id)
);

-- Local Offline User Feedback
CREATE TABLE IF NOT EXISTS user_feedback (
    feedback_id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL REFERENCES reports(report_id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    status TEXT NOT NULL,
    comment TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_feedback_report_id ON user_feedback(report_id);
"""

MIGRATIONS: list[tuple[int, str, str]] = [
    (1, "Initial ReviewGuard Persistence Schema", MIGRATION_V1),
]


def ensure_schema(db: DatabaseManager) -> None:
    """Apply all pending migrations to bring the database to CURRENT_SCHEMA_VERSION."""
    with db.transaction() as cursor:
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL,
                description TEXT NOT NULL
            );
            """
        )

        cursor.execute("SELECT version FROM schema_migrations ORDER BY version ASC;")
        applied_versions = {row["version"] for row in cursor.fetchall()}

        for version, desc, sql in MIGRATIONS:
            if version not in applied_versions:
                logger.info("Applying ReviewGuard SQLite migration v%d: %s", version, desc)
                cursor.executescript(sql)
                now = datetime.now(timezone.utc).isoformat()
                cursor.execute(
                    "INSERT INTO schema_migrations (version, applied_at, description) VALUES (?, ?, ?);",
                    (version, now, desc),
                )

