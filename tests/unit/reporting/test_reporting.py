"""Unit tests for reporting domain models and assembler."""

from __future__ import annotations

import json
import pytest
from pydantic import ValidationError

from reviewguard.domain.models import CoverageGap, Diagnostic
from reviewguard.findings.models import (
    FindingCounts,
    FindingsResult,
)
from reviewguard.policy.loader import load_bundle
from reviewguard.reporting.assembler import assemble_compliance_report
from reviewguard.reporting.models import (
    ComplianceReport,
    CoverageAndLimitations,
    ReportMetadata,
    ReportStatus,
    ReportSummary,
)
from tests.unit.findings.conftest import make_scan_result


class TestReportingModels:
    def test_compliance_report_is_frozen(self):
        meta = ReportMetadata(
            report_id="rep-1",
            scan_id="scan-1",
            generated_at="2026-10-18T00:00:00Z",
            scanner_version="0.1.0",
            policy_bundle_version="0.1.0",
            platform="ios",
            artifact_sha256="a" * 64,
            artifact_kind="ipa",
            status=ReportStatus.COMPLETED,
        )
        summary = ReportSummary(
            outcome_statement="Clean",
            total_findings=0,
            confirmed_findings=0,
            potential_findings=0,
            inconclusive_findings=0,
            has_critical_findings=False,
            coverage_statement="Full",
        )
        counts = FindingCounts(
            total=0,
            confirmed=0,
            potential=0,
            inconclusive=0,
            by_severity={},
            by_category={},
        )
        report = ComplianceReport(
            metadata=meta,
            summary=summary,
            findings=(),
            counts=counts,
            coverage=CoverageAndLimitations(),
        )

        with pytest.raises(ValidationError):
            report.findings = ()  # type: ignore[misc]

    def test_compliance_report_forbids_extra(self):
        meta = ReportMetadata(
            report_id="rep-1",
            scan_id="scan-1",
            generated_at="2026-10-18T00:00:00Z",
            scanner_version="0.1.0",
            policy_bundle_version="0.1.0",
            platform="ios",
            artifact_sha256="a" * 64,
            artifact_kind="ipa",
            status=ReportStatus.COMPLETED,
        )
        summary = ReportSummary(
            outcome_statement="Clean",
            total_findings=0,
            confirmed_findings=0,
            potential_findings=0,
            inconclusive_findings=0,
            has_critical_findings=False,
            coverage_statement="Full",
        )
        counts = FindingCounts(
            total=0,
            confirmed=0,
            potential=0,
            inconclusive=0,
            by_severity={},
            by_category={},
        )
        data = {
            "metadata": meta,
            "summary": summary,
            "findings": (),
            "counts": counts,
            "coverage": CoverageAndLimitations(),
            "unexpected_extra_key": True,
        }
        with pytest.raises(ValidationError):
            ComplianceReport(**data)


class TestReportAssembler:
    def test_assemble_clean_report(self):
        bundle = load_bundle()
        scan = make_scan_result(observations=(), gaps=(), artifact_kind="ipa")
        counts = FindingCounts(
            total=0,
            confirmed=0,
            potential=0,
            inconclusive=0,
            by_severity={},
            by_category={},
        )
        findings_res = FindingsResult(
            artifact_sha256=scan.artifact_sha256,
            scanner_version="0.1.0",
            bundle_version=bundle.bundle_version,
            findings=(),
            counts=counts,
        )

        report = assemble_compliance_report(scan, findings_res, bundle)

        assert report.metadata.status == ReportStatus.COMPLETED
        assert report.metadata.platform == "ios"
        assert report.summary.total_findings == 0
        assert "Absence of findings does not guarantee" in report.summary.outcome_statement
        assert "Full artifact structural coverage achieved" in report.summary.coverage_statement

        # Canonical JSON round-trip
        canonical = report.to_canonical_json()
        parsed = json.loads(canonical)
        assert parsed["metadata"]["status"] == "COMPLETED"
        assert parsed["summary"]["total_findings"] == 0

    def test_assemble_report_with_gaps(self):
        bundle = load_bundle()
        gap = CoverageGap(locator="manifest.file", reason="encrypted")
        scan = make_scan_result(observations=(), gaps=(gap,), artifact_kind="ipa")
        counts = FindingCounts(
            total=0,
            confirmed=0,
            potential=0,
            inconclusive=0,
            by_severity={},
            by_category={},
        )
        findings_res = FindingsResult(
            artifact_sha256=scan.artifact_sha256,
            scanner_version="0.1.0",
            bundle_version=bundle.bundle_version,
            findings=(),
            counts=counts,
        )

        report = assemble_compliance_report(scan, findings_res, bundle)

        assert report.metadata.status == ReportStatus.COMPLETED_WITH_GAPS
        assert len(report.coverage.coverage_gaps) == 1
        assert "1 coverage limitation(s) noted" in report.summary.coverage_statement

    def test_integrity_hash_verification(self):
        bundle = load_bundle()
        scan = make_scan_result(observations=(), gaps=(), artifact_kind="ipa")
        counts = FindingCounts(
            total=0,
            confirmed=0,
            potential=0,
            inconclusive=0,
            by_severity={},
            by_category={},
        )
        findings_res = FindingsResult(
            artifact_sha256=scan.artifact_sha256,
            scanner_version="0.1.0",
            bundle_version=bundle.bundle_version,
            findings=(),
            counts=counts,
        )
        report = assemble_compliance_report(scan, findings_res, bundle)

        assert len(report.metadata.integrity_hash) == 64
        assert report.verify_integrity() is True

    def test_tamper_detection(self):
        bundle = load_bundle()
        scan = make_scan_result(observations=(), gaps=(), artifact_kind="ipa")
        counts = FindingCounts(
            total=0,
            confirmed=0,
            potential=0,
            inconclusive=0,
            by_severity={},
            by_category={},
        )
        findings_res = FindingsResult(
            artifact_sha256=scan.artifact_sha256,
            scanner_version="0.1.0",
            bundle_version=bundle.bundle_version,
            findings=(),
            counts=counts,
        )
        report = assemble_compliance_report(scan, findings_res, bundle)

        # Alter metadata integrity hash to simulate tampering
        tampered_meta = report.metadata.model_dump()
        tampered_meta["integrity_hash"] = "0" * 64
        tampered_report = ComplianceReport(
            metadata=ReportMetadata(**tampered_meta),
            summary=report.summary,
            findings=report.findings,
            counts=report.counts,
            coverage=report.coverage,
        )
        assert tampered_report.verify_integrity() is False
