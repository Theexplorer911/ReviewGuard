"""Unit tests for historical report diffing."""

from __future__ import annotations

import pytest

from reviewguard.findings.models import (
    FindingCounts,
    FindingsResult,
    FindingStatus,
)
from reviewguard.policy.loader import load_bundle
from reviewguard.reporting.assembler import assemble_compliance_report
from reviewguard.reporting.diff import compare_reports
from reviewguard.reporting.models import FindingDiffStatus
from reviewguard.domain.models import CoverageGap
from tests.unit.evaluation.test_matcher_and_detection import _make_dummy_finding
from tests.unit.findings.conftest import make_scan_result


def _build_report_with_findings(findings, gaps=()):
    bundle = load_bundle()
    counts = FindingCounts(
        total=len(findings),
        confirmed=len(findings),
        potential=0,
        inconclusive=0,
        by_severity={"HIGH": len(findings)},
        by_category={"test": len(findings)},
    )
    scan = make_scan_result(observations=(), gaps=gaps, artifact_kind="ipa")
    findings_res = FindingsResult(
        artifact_sha256=scan.artifact_sha256,
        scanner_version="0.1.0",
        bundle_version=bundle.bundle_version,
        findings=tuple(findings),
        counts=counts,
    )
    return assemble_compliance_report(scan, findings_res, bundle)


class TestReportDiff:
    def test_diff_resolved_finding(self):
        f1 = _make_dummy_finding("RULE-001")
        base = _build_report_with_findings([f1])
        cand = _build_report_with_findings([])

        diff = compare_reports(base, cand)

        assert diff.resolved_count == 1
        assert diff.new_count == 0
        assert diff.finding_diffs[0].diff_status == FindingDiffStatus.RESOLVED
        assert diff.finding_diffs[0].rule_id == "RULE-001"

    def test_diff_new_finding(self):
        f1 = _make_dummy_finding("RULE-NEW")
        base = _build_report_with_findings([])
        cand = _build_report_with_findings([f1])

        diff = compare_reports(base, cand)

        assert diff.resolved_count == 0
        assert diff.new_count == 1
        assert diff.finding_diffs[0].diff_status == FindingDiffStatus.NEW
        assert diff.finding_diffs[0].rule_id == "RULE-NEW"

    def test_diff_persistent_finding(self):
        f1 = _make_dummy_finding("RULE-SAME")
        base = _build_report_with_findings([f1])
        cand = _build_report_with_findings([f1])

        diff = compare_reports(base, cand)

        assert diff.persistent_count == 1
        assert diff.finding_diffs[0].diff_status == FindingDiffStatus.PERSISTENT

    def test_diff_mutated_finding(self):
        f_base = _make_dummy_finding("RULE-MUT", severity="HIGH", status=FindingStatus.POTENTIAL)
        f_cand = _make_dummy_finding("RULE-MUT", severity="CRITICAL", status=FindingStatus.CONFIRMED)

        base = _build_report_with_findings([f_base])
        cand = _build_report_with_findings([f_cand])

        diff = compare_reports(base, cand)

        assert diff.mutated_count == 1
        item = diff.finding_diffs[0]
        assert item.diff_status == FindingDiffStatus.MUTATED
        assert any("Severity changed" in c for c in item.changes)
        assert any("Status changed" in c for c in item.changes)

    def test_diff_coverage_delta(self):
        gap = CoverageGap(locator="file.plist", reason="unreadable")
        base = _build_report_with_findings([], gaps=(gap,))
        cand = _build_report_with_findings([], gaps=())

        diff = compare_reports(base, cand)
        assert "Coverage improved: 1 gap(s) resolved" in diff.coverage_delta
