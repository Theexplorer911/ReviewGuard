"""SQLite repository implementation for ReviewGuard scans, reports, diffs, and feedback."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path

from reviewguard.domain.models import ScanResult
from reviewguard.persistence.connection import DatabaseManager
from reviewguard.persistence.errors import DatabaseCorruptedError, RecordNotFoundError
from reviewguard.persistence.models import (
    FeedbackItem,
    FeedbackStatus,
    HistoryFilter,
    ReportRecordSummary,
    ScanRecordSummary,
)
from reviewguard.persistence.schema import ensure_schema
from reviewguard.reporting.diff import compare_reports
from reviewguard.reporting.models import ComplianceReport, ReportDiff

logger = logging.getLogger(__name__)


class SQLiteRepository:
    """Production SQLite repository managing persistence and queries."""

    def __init__(self, db: DatabaseManager | Path | str | None = None) -> None:
        if isinstance(db, DatabaseManager):
            self.db = db
        else:
            self.db = DatabaseManager(db)
        ensure_schema(self.db)

    # ── Scan Operations ────────────────────────────────────────────────────────

    def save_scan(
        self,
        scan_result: ScanResult,
        artifact_name: str,
        platform: str | None = None,
        scan_id: str | None = None,
        duration_ms: int = 0,
        status: str = "COMPLETED",
    ) -> str:
        """Persist a ScanResult domain object into SQLite."""
        if not scan_id:
            scan_id = f"scan_{scan_result.artifact_sha256[:12]}_{uuid.uuid4().hex[:8]}"

        resolved_platform = platform or ("ios" if scan_result.artifact_kind == "ipa" else "android")
        scanned_at = datetime.now(timezone.utc).isoformat()
        raw_json = scan_result.to_canonical_json()

        with self.db.transaction() as cursor:
            cursor.execute(
                """
                INSERT OR REPLACE INTO scans (
                    scan_id, artifact_sha256, artifact_name, artifact_kind,
                    platform, scanned_at, scanner_version, duration_ms,
                    status, raw_scan_result_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    scan_id,
                    scan_result.artifact_sha256,
                    artifact_name,
                    scan_result.artifact_kind,
                    resolved_platform,
                    scanned_at,
                    scan_result.scanner_version,
                    duration_ms,
                    status,
                    raw_json,
                ),
            )

        logger.debug("Persisted scan execution %s (artifact %s)", scan_id, scan_result.artifact_sha256[:12])
        return scan_id

    def get_scan(self, scan_id: str) -> ScanResult | None:
        """Retrieve and deserialize a stored ScanResult by scan_id."""
        with self.db.readonly_cursor() as cursor:
            cursor.execute(
                "SELECT raw_scan_result_json FROM scans WHERE scan_id = ?;",
                (scan_id,),
            )
            row = cursor.fetchone()
            if not row:
                return None
            return ScanResult.model_validate_json(row["raw_scan_result_json"])

    def list_scans(self, filter: HistoryFilter | None = None) -> list[ScanRecordSummary]:
        """Query scan execution history with optional filtering."""
        query = ["SELECT scan_id, artifact_sha256, artifact_name, artifact_kind, platform, scanned_at, scanner_version, duration_ms, status FROM scans"]
        params: list[object] = []
        clauses: list[str] = []

        if filter:
            if filter.artifact_sha256:
                clauses.append("artifact_sha256 = ?")
                params.append(filter.artifact_sha256)
            if filter.platform:
                clauses.append("platform = ?")
                params.append(filter.platform)
            if filter.status:
                clauses.append("status = ?")
                params.append(filter.status)
            if filter.from_date:
                clauses.append("scanned_at >= ?")
                params.append(filter.from_date)
            if filter.to_date:
                clauses.append("scanned_at <= ?")
                params.append(filter.to_date)

        if clauses:
            query.append("WHERE " + " AND ".join(clauses))

        query.append("ORDER BY scanned_at DESC, rowid DESC")
        limit = filter.limit if filter else 50
        offset = filter.offset if filter else 0
        query.append("LIMIT ? OFFSET ?;")
        params.extend([limit, offset])

        with self.db.readonly_cursor() as cursor:
            cursor.execute(" ".join(query), params)
            rows = cursor.fetchall()

        return [
            ScanRecordSummary(
                scan_id=row["scan_id"],
                artifact_sha256=row["artifact_sha256"],
                artifact_name=row["artifact_name"],
                artifact_kind=row["artifact_kind"],
                platform=row["platform"],
                scanned_at=row["scanned_at"],
                scanner_version=row["scanner_version"],
                duration_ms=row["duration_ms"],
                status=row["status"],
            )
            for row in rows
        ]

    # ── Report Operations ──────────────────────────────────────────────────────

    def save_report(self, report: ComplianceReport) -> str:
        """Persist a ComplianceReport and index its findings."""
        meta = report.metadata
        summary = report.summary
        canonical_json = report.to_canonical_json()

        with self.db.transaction() as cursor:
            # Ensure parent scan row exists so foreign key constraint is satisfied
            cursor.execute("SELECT 1 FROM scans WHERE scan_id = ?;", (meta.scan_id,))
            if not cursor.fetchone():
                cursor.execute(
                    """
                    INSERT INTO scans (
                        scan_id, artifact_sha256, artifact_name, artifact_kind,
                        platform, scanned_at, scanner_version, duration_ms,
                        status, raw_scan_result_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        meta.scan_id,
                        meta.artifact_sha256,
                        meta.artifact_name,
                        meta.artifact_kind,
                        meta.platform,
                        meta.generated_at,
                        meta.scanner_version,
                        0,
                        meta.status.value,
                        "{}",
                    ),
                )

            cursor.execute(
                """
                INSERT OR REPLACE INTO reports (
                    report_id, scan_id, generated_at, report_schema_version,
                    scanner_version, policy_bundle_version, platform,
                    artifact_sha256, artifact_name, status, integrity_hash,
                    total_findings, confirmed_findings, potential_findings,
                    inconclusive_findings, has_critical_findings, canonical_report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    meta.report_id,
                    meta.scan_id,
                    meta.generated_at,
                    meta.report_schema_version,
                    meta.scanner_version,
                    meta.policy_bundle_version,
                    meta.platform,
                    meta.artifact_sha256,
                    meta.artifact_name,
                    meta.status.value,
                    meta.integrity_hash,
                    summary.total_findings,
                    summary.confirmed_findings,
                    summary.potential_findings,
                    summary.inconclusive_findings,
                    1 if summary.has_critical_findings else 0,
                    canonical_json,
                ),
            )

            # Re-index findings for fast querying
            cursor.execute("DELETE FROM report_findings WHERE report_id = ?;", (meta.report_id,))
            for finding in report.findings:
                fid = f"{meta.report_id}_{finding.rule_id}_{uuid.uuid4().hex[:6]}"
                cursor.execute(
                    """
                    INSERT INTO report_findings (id, report_id, rule_id, severity, status, category, title)
                    VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        fid,
                        meta.report_id,
                        finding.rule_id,
                        finding.severity,
                        finding.status.value,
                        finding.category,
                        finding.title,
                    ),
                )

        logger.debug("Persisted ComplianceReport %s with %d findings", meta.report_id, len(report.findings))
        return meta.report_id

    def get_report(self, report_id: str, verify_integrity: bool = True) -> ComplianceReport | None:
        """Retrieve and deserialize a ComplianceReport by report_id with optional integrity check."""
        with self.db.readonly_cursor() as cursor:
            cursor.execute(
                "SELECT canonical_report_json FROM reports WHERE report_id = ?;",
                (report_id,),
            )
            row = cursor.fetchone()
            if not row:
                return None

            report = ComplianceReport.model_validate_json(row["canonical_report_json"])
            if verify_integrity and not report.verify_integrity():
                raise DatabaseCorruptedError(
                    f"Integrity check failed for stored report {report_id}. Payload does not match recorded SHA-256 integrity hash."
                )
            return report

    def get_latest_report(
        self,
        artifact_sha256: str | None = None,
        platform: str | None = None,
        verify_integrity: bool = True,
    ) -> ComplianceReport | None:
        """Fetch the most recently generated ComplianceReport."""
        query = ["SELECT report_id FROM reports"]
        params: list[object] = []
        clauses: list[str] = []

        if artifact_sha256:
            clauses.append("artifact_sha256 = ?")
            params.append(artifact_sha256)
        if platform:
            clauses.append("platform = ?")
            params.append(platform)

        if clauses:
            query.append("WHERE " + " AND ".join(clauses))

        query.append("ORDER BY generated_at DESC, rowid DESC LIMIT 1;")

        with self.db.readonly_cursor() as cursor:
            cursor.execute(" ".join(query), params)
            row = cursor.fetchone()
            if not row:
                return None
            return self.get_report(row["report_id"], verify_integrity=verify_integrity)

    def list_reports(self, filter: HistoryFilter | None = None) -> list[ReportRecordSummary]:
        """List stored compliance reports with metadata and finding counts."""
        query = [
            """
            SELECT report_id, scan_id, generated_at, report_schema_version,
                   scanner_version, policy_bundle_version, platform,
                   artifact_sha256, artifact_name, status, integrity_hash,
                   total_findings, confirmed_findings, potential_findings,
                   inconclusive_findings, has_critical_findings
            FROM reports
            """
        ]
        params: list[object] = []
        clauses: list[str] = []

        if filter:
            if filter.artifact_sha256:
                clauses.append("artifact_sha256 = ?")
                params.append(filter.artifact_sha256)
            if filter.platform:
                clauses.append("platform = ?")
                params.append(filter.platform)
            if filter.status:
                clauses.append("status = ?")
                params.append(filter.status)
            if filter.from_date:
                clauses.append("generated_at >= ?")
                params.append(filter.from_date)
            if filter.to_date:
                clauses.append("generated_at <= ?")
                params.append(filter.to_date)

        if clauses:
            query.append("WHERE " + " AND ".join(clauses))

        query.append("ORDER BY generated_at DESC, rowid DESC")
        limit = filter.limit if filter else 50
        offset = filter.offset if filter else 0
        query.append("LIMIT ? OFFSET ?;")
        params.extend([limit, offset])

        with self.db.readonly_cursor() as cursor:
            cursor.execute(" ".join(query), params)
            rows = cursor.fetchall()

        return [
            ReportRecordSummary(
                report_id=row["report_id"],
                scan_id=row["scan_id"],
                generated_at=row["generated_at"],
                report_schema_version=row["report_schema_version"],
                scanner_version=row["scanner_version"],
                policy_bundle_version=row["policy_bundle_version"],
                platform=row["platform"],
                artifact_sha256=row["artifact_sha256"],
                artifact_name=row["artifact_name"],
                status=row["status"],
                integrity_hash=row["integrity_hash"],
                total_findings=row["total_findings"],
                confirmed_findings=row["confirmed_findings"],
                potential_findings=row["potential_findings"],
                inconclusive_findings=row["inconclusive_findings"],
                has_critical_findings=bool(row["has_critical_findings"]),
            )
            for row in rows
        ]

    def delete_report(self, report_id: str) -> bool:
        """Delete a report by report_id. Cascades to findings and diffs."""
        with self.db.transaction() as cursor:
            cursor.execute("DELETE FROM reports WHERE report_id = ?;", (report_id,))
            return cursor.rowcount > 0

    # ── Diff Operations ────────────────────────────────────────────────────────

    def compare_and_save_diff(self, base_report_id: str, candidate_report_id: str) -> ReportDiff:
        """Compare two historical reports and persist the resulting diff."""
        # 1. Check if diff is already cached
        existing = self.get_diff(base_report_id, candidate_report_id)
        if existing:
            return existing

        # 2. Fetch base and candidate reports
        base = self.get_report(base_report_id)
        if not base:
            raise RecordNotFoundError(f"Base report not found: {base_report_id}")

        cand = self.get_report(candidate_report_id)
        if not cand:
            raise RecordNotFoundError(f"Candidate report not found: {candidate_report_id}")

        # 3. Compute diff
        diff = compare_reports(base, cand)
        diff_id = f"diff_{base_report_id[:8]}_{candidate_report_id[:8]}"
        created_at = datetime.now(timezone.utc).isoformat()
        canonical_json = diff.to_canonical_json()

        with self.db.transaction() as cursor:
            cursor.execute(
                """
                INSERT OR REPLACE INTO report_diffs (
                    diff_id, base_report_id, candidate_report_id, created_at,
                    resolved_count, new_count, persistent_count, mutated_count,
                    canonical_diff_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    diff_id,
                    base_report_id,
                    candidate_report_id,
                    created_at,
                    diff.resolved_count,
                    diff.new_count,
                    diff.persistent_count,
                    diff.mutated_count,
                    canonical_json,
                ),
            )

        logger.debug("Persisted diff between %s and %s", base_report_id, candidate_report_id)
        return diff

    def get_diff(self, base_report_id: str, candidate_report_id: str) -> ReportDiff | None:
        """Fetch a previously computed and cached ReportDiff."""
        with self.db.readonly_cursor() as cursor:
            cursor.execute(
                """
                SELECT canonical_diff_json FROM report_diffs
                WHERE base_report_id = ? AND candidate_report_id = ?;
                """,
                (base_report_id, candidate_report_id),
            )
            row = cursor.fetchone()
            if not row:
                return None
            return ReportDiff.model_validate_json(row["canonical_diff_json"])

    # ── Feedback Operations ────────────────────────────────────────────────────

    def save_feedback(
        self,
        report_id: str,
        rule_id: str,
        status: FeedbackStatus | str,
        comment: str = "",
    ) -> str:
        """Record local offline user feedback on a rule finding."""
        feedback_id = f"fb_{uuid.uuid4().hex[:12]}"
        status_str = status.value if isinstance(status, FeedbackStatus) else str(status)
        created_at = datetime.now(timezone.utc).isoformat()

        with self.db.transaction() as cursor:
            cursor.execute(
                """
                INSERT INTO user_feedback (feedback_id, report_id, rule_id, status, comment, created_at)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (feedback_id, report_id, rule_id, status_str, comment, created_at),
            )
        return feedback_id

    def list_feedback(self, report_id: str) -> list[FeedbackItem]:
        """Retrieve all user feedback annotations recorded for a report."""
        with self.db.readonly_cursor() as cursor:
            cursor.execute(
                "SELECT feedback_id, report_id, rule_id, status, comment, created_at FROM user_feedback WHERE report_id = ? ORDER BY created_at ASC;",
                (report_id,),
            )
            rows = cursor.fetchall()

        return [
            FeedbackItem(
                feedback_id=row["feedback_id"],
                report_id=row["report_id"],
                rule_id=row["rule_id"],
                status=FeedbackStatus(row["status"]),
                comment=row["comment"] or "",
                created_at=row["created_at"],
            )
            for row in rows
        ]

    # ── Maintenance & Counts ───────────────────────────────────────────────────

    def count_scans(self) -> int:
        """Count total scan executions stored."""
        with self.db.readonly_cursor() as cursor:
            cursor.execute("SELECT COUNT(*) as cnt FROM scans;")
            return cursor.fetchone()["cnt"]

    def count_reports(self) -> int:
        """Count total compliance reports stored."""
        with self.db.readonly_cursor() as cursor:
            cursor.execute("SELECT COUNT(*) as cnt FROM reports;")
            return cursor.fetchone()["cnt"]

    def purge_all(self) -> None:
        """Delete all stored data across all tables (used primarily in test teardown)."""
        with self.db.transaction() as cursor:
            cursor.execute("DELETE FROM user_feedback;")
            cursor.execute("DELETE FROM report_diffs;")
            cursor.execute("DELETE FROM report_findings;")
            cursor.execute("DELETE FROM reports;")
            cursor.execute("DELETE FROM scans;")

    def close(self) -> None:
        """Close underlying database connections."""
        self.db.close()
