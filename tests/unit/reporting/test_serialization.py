"""Unit tests for report serialization and loading."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from reviewguard.policy.loader import load_bundle
from reviewguard.reporting.assembler import assemble_compliance_report
from reviewguard.reporting.serialization import (
    ReportSerializationError,
    load_report,
    verify_report_integrity,
)
from tests.unit.evaluation.test_matcher_and_detection import _make_dummy_finding
from tests.unit.findings.conftest import make_scan_result
from reviewguard.findings.models import FindingCounts, FindingsResult


@pytest.fixture
def test_report():
    bundle = load_bundle()
    f1 = _make_dummy_finding("RULE-001")
    counts = FindingCounts(
        total=1,
        confirmed=1,
        potential=0,
        inconclusive=0,
        by_severity={"HIGH": 1},
        by_category={"privacy": 1},
    )
    scan = make_scan_result(observations=(), gaps=(), artifact_kind="ipa")
    findings_res = FindingsResult(
        artifact_sha256=scan.artifact_sha256,
        scanner_version="0.1.0",
        bundle_version=bundle.bundle_version,
        findings=(f1,),
        counts=counts,
    )
    return assemble_compliance_report(scan, findings_res, bundle)


class TestSerialization:
    def test_load_report_from_json_string(self, test_report):
        raw_json = test_report.to_canonical_json()
        loaded = load_report(raw_json)

        assert loaded.metadata.report_id == test_report.metadata.report_id
        assert len(loaded.findings) == 1
        assert verify_report_integrity(loaded) is True

    def test_load_report_from_file_path(self, tmp_path, test_report):
        file_path = tmp_path / "compliance_report.json"
        file_path.write_text(test_report.to_canonical_json(), encoding="utf-8")

        loaded = load_report(file_path)
        assert loaded.metadata.report_id == test_report.metadata.report_id
        assert verify_report_integrity(loaded) is True

    def test_load_report_from_dict(self, test_report):
        loaded = load_report(test_report.model_dump())
        assert loaded.metadata.report_id == test_report.metadata.report_id
        assert verify_report_integrity(loaded) is True

    def test_load_report_invalid_json_raises(self):
        with pytest.raises(ReportSerializationError):
            load_report("INVALID_NON_JSON")

    def test_load_report_invalid_schema_raises(self):
        with pytest.raises(ReportSerializationError):
            load_report({"missing_metadata": True})
