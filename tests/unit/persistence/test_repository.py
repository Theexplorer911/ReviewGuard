"""Unit tests for SQLiteRepository CRUD, diff caching, and tamper integrity."""

from __future__ import annotations

import pytest

from reviewguard.domain.models import CoverageGap, Diagnostic, Observation, ScanOptions, ScanResult
from reviewguard.findings.models import Finding, FindingCounts, FindingStatus
from reviewguard.persistence.errors import DatabaseCorruptedError, RecordNotFoundError
from reviewguard.persistence.models import FeedbackStatus, HistoryFilter
from reviewguard.persistence.repository import SQLiteRepository
from reviewguard.policy.loader import load_bundle
from reviewguard.reporting.assembler import assemble_compliance_report
from reviewguard.reporting.models import ComplianceReport, FindingDiffStatus
from tests.unit.evaluation.test_matcher_and_detection import _make_dummy_finding


def _make_dummy_scan(sha: str = "a" * 64, kind: str = "ipa") -> ScanResult:
    return ScanResult(
        artifact_sha256=sha,
        artifact_kind=kind,
        scanner_version="0.1.0",
        observations=(
            Observation(
                id="obs_01",
                kind="permission",
                locator="Info.plist:NSCameraUsageDescription",
                source_path="Payload/App.app/Info.plist",
                value="Camera access needed",
                extractor="IosInfoPlistExtractor",
                extractor_version="0.1.0",
            ),
        ),
        coverage_gaps=(
            CoverageGap(locator="Payload/App.app/Watch", reason="unsupported_architecture"),
        ),
        diagnostics=(
            Diagnostic(code="W_TEST", locator="test.txt", detail="Sample diagnostic"),
        ),
    )


def _make_dummy_report(
    report_id: str,
    scan_id: str,
    findings: tuple[Finding, ...],
    sha: str = "a" * 64,
    platform: str = "ios",
) -> ComplianceReport:
    bundle = load_bundle()
    counts = FindingCounts(
        total=len(findings),
        confirmed=len(findings),
        potential=0,
        inconclusive=0,
        by_severity={"HIGH": len(findings)},
        by_category={"privacy_manifest": len(findings)},
    )
    scan = _make_dummy_scan(sha=sha, kind="ipa" if platform == "ios" else "apk")
    from reviewguard.findings.models import FindingsResult
    findings_res = FindingsResult(
        artifact_sha256=scan.artifact_sha256,
        scanner_version="0.1.0",
        bundle_version=bundle.bundle_version,
        findings=findings,
        counts=counts,
    )
    report = assemble_compliance_report(scan, findings_res, bundle)
    # Recreate with given report_id and scan_id
    meta = report.metadata.model_copy(update={"report_id": report_id, "scan_id": scan_id})
    return report.model_copy(update={"metadata": meta})


class TestSQLiteRepository:
    def test_save_and_get_scan(self):
        repo = SQLiteRepository(":memory:")
        scan = _make_dummy_scan()

        scan_id = repo.save_scan(scan, artifact_name="SampleApp.ipa", scan_id="scan_001", duration_ms=120)
        assert scan_id == "scan_001"

        loaded = repo.get_scan("scan_001")
        assert loaded is not None
        assert loaded.artifact_sha256 == scan.artifact_sha256
        assert loaded.artifact_kind == "ipa"
        assert len(loaded.observations) == 1
        assert loaded.observations[0].id == "obs_01"
        assert len(loaded.coverage_gaps) == 1

        repo.close()

    def test_list_scans_with_filter(self):
        repo = SQLiteRepository(":memory:")
        scan1 = _make_dummy_scan(sha="1" * 64, kind="ipa")
        scan2 = _make_dummy_scan(sha="2" * 64, kind="apk")

        repo.save_scan(scan1, "App1.ipa", scan_id="scan_1")
        repo.save_scan(scan2, "App2.apk", scan_id="scan_2")

        all_scans = repo.list_scans()
        assert len(all_scans) == 2

        ios_scans = repo.list_scans(HistoryFilter(platform="ios"))
        assert len(ios_scans) == 1
        assert ios_scans[0].scan_id == "scan_1"

        sha_scans = repo.list_scans(HistoryFilter(artifact_sha256="2" * 64))
        assert len(sha_scans) == 1
        assert sha_scans[0].scan_id == "scan_2"

        repo.close()

    def test_save_and_get_report(self):
        repo = SQLiteRepository(":memory:")
        finding1 = _make_dummy_finding("PRIV-IOS-001")
        report = _make_dummy_report("rep_001", "scan_001", (finding1,))

        saved_id = repo.save_report(report)
        assert saved_id == "rep_001"

        loaded = repo.get_report("rep_001")
        assert loaded is not None
        assert loaded.metadata.report_id == "rep_001"
        assert loaded.summary.total_findings == 1
        assert len(loaded.findings) == 1
        assert loaded.findings[0].rule_id == "PRIV-IOS-001"
        assert loaded.verify_integrity() is True

        repo.close()

    def test_report_integrity_verification_failure(self):
        repo = SQLiteRepository(":memory:")
        finding1 = _make_dummy_finding("PRIV-IOS-001")
        report = _make_dummy_report("rep_tamper", "scan_tamper", (finding1,))
        repo.save_report(report)

        # Directly tamper with the stored JSON payload in SQLite
        with repo.db.transaction() as cursor:
            cursor.execute(
                "UPDATE reports SET canonical_report_json = replace(canonical_report_json, '\"total\":1', '\"total\":99') WHERE report_id = 'rep_tamper';"
            )

        with pytest.raises(DatabaseCorruptedError, match="Integrity check failed"):
            repo.get_report("rep_tamper", verify_integrity=True)

        repo.close()

    def test_compare_and_save_diff(self):
        repo = SQLiteRepository(":memory:")
        f1 = _make_dummy_finding("PRIV-IOS-001")
        f2 = _make_dummy_finding("PRIV-IOS-002")

        # Base has f1; candidate has f2 (so f1 is resolved, f2 is new)
        base = _make_dummy_report("rep_base", "scan_base", (f1,))
        cand = _make_dummy_report("rep_cand", "scan_cand", (f2,))

        repo.save_report(base)
        repo.save_report(cand)

        diff = repo.compare_and_save_diff("rep_base", "rep_cand")
        assert diff.resolved_count == 1
        assert diff.new_count == 1

        resolved_items = [d for d in diff.finding_diffs if d.diff_status == FindingDiffStatus.RESOLVED]
        assert len(resolved_items) == 1
        assert resolved_items[0].rule_id == "PRIV-IOS-001"

        new_items = [d for d in diff.finding_diffs if d.diff_status == FindingDiffStatus.NEW]
        assert len(new_items) == 1
        assert new_items[0].rule_id == "PRIV-IOS-002"

        # Verify cached retrieval
        cached = repo.get_diff("rep_base", "rep_cand")
        assert cached is not None
        assert cached.resolved_count == 1
        assert cached.new_count == 1

        repo.close()

    def test_diff_missing_reports_raises_error(self):
        repo = SQLiteRepository(":memory:")
        with pytest.raises(RecordNotFoundError, match="Base report not found"):
            repo.compare_and_save_diff("missing_1", "missing_2")
        repo.close()

    def test_user_feedback_workflow(self):
        repo = SQLiteRepository(":memory:")
        f1 = _make_dummy_finding("PRIV-IOS-001")
        report = _make_dummy_report("rep_fb", "scan_fb", (f1,))
        repo.save_report(report)

        fb_id = repo.save_feedback(
            report_id="rep_fb",
            rule_id="PRIV-IOS-001",
            status=FeedbackStatus.FALSE_POSITIVE,
            comment="Manifest is provided in nested framework.",
        )
        assert fb_id.startswith("fb_")

        feedbacks = repo.list_feedback("rep_fb")
        assert len(feedbacks) == 1
        assert feedbacks[0].rule_id == "PRIV-IOS-001"
        assert feedbacks[0].status == FeedbackStatus.FALSE_POSITIVE
        assert "nested framework" in feedbacks[0].comment

        repo.close()

    def test_cascade_delete_report(self):
        repo = SQLiteRepository(":memory:")
        f1 = _make_dummy_finding("PRIV-IOS-001")
        report = _make_dummy_report("rep_del", "scan_del", (f1,))
        repo.save_report(report)

        repo.save_feedback("rep_del", "PRIV-IOS-001", FeedbackStatus.AGREE)

        assert repo.delete_report("rep_del") is True
        assert repo.get_report("rep_del") is None
        assert repo.list_feedback("rep_del") == []

        repo.close()
