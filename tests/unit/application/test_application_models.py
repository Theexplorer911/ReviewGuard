"""Unit tests for Application Layer Pydantic models."""

from __future__ import annotations

from pathlib import Path
import pytest
from pydantic import ValidationError

from reviewguard.application.models import (
    ExportedFile,
    OutputFormat,
    ScanRequest,
    ScanResponse,
)
from reviewguard.domain.models import ScanLimits
from reviewguard.findings.models import FindingCounts
from reviewguard.reporting.models import (
    ComplianceReport,
    CoverageAndLimitations,
    ReportMetadata,
    ReportStatus,
    ReportSummary,
)


@pytest.fixture
def temp_artifact_file(tmp_path: Path) -> Path:
    f = tmp_path / "app.ipa"
    f.write_bytes(b"dummy")
    return f


@pytest.fixture
def sample_report() -> ComplianceReport:
    meta = ReportMetadata(
        report_id="rep-1",
        scan_id="scan-1",
        platform="ios",
        artifact_name="app.ipa",
        artifact_sha256="a" * 64,
        artifact_kind="ipa",
        scanner_version="0.1.0",
        policy_bundle_version="1.0.0",
        generated_at="2026-10-31T00:00:00Z",
        status=ReportStatus.COMPLETED,
        integrity_hash="h" * 64,
    )
    summary = ReportSummary(
        outcome_statement="Clean",
        total_findings=0,
        confirmed_findings=0,
        potential_findings=0,
        inconclusive_findings=0,
        has_critical_findings=False,
        coverage_statement="Complete",
    )
    cov = CoverageAndLimitations(
        coverage_gaps=(),
        diagnostics=(),
        unsupported_checks=(),
    )
    counts = FindingCounts(
        total=0,
        confirmed=0,
        potential=0,
        inconclusive=0,
        by_severity={},
        by_category={},
    )
    return ComplianceReport(
        metadata=meta,
        summary=summary,
        coverage=cov,
        counts=counts,
        findings=(),
    )


def test_scan_request_valid(temp_artifact_file: Path):
    req = ScanRequest(artifact_path=temp_artifact_file)
    assert req.artifact_path == temp_artifact_file.resolve()
    assert req.platform is None
    assert req.output_formats == (OutputFormat.TERMINAL,)
    assert req.fail_on_confirmed is False


def test_scan_request_nonexistent_artifact_raises(tmp_path: Path):
    with pytest.raises(ValidationError) as exc_info:
        ScanRequest(artifact_path=tmp_path / "nonexistent.ipa")
    assert "does not exist" in str(exc_info.value)


def test_scan_request_directory_artifact_raises(tmp_path: Path):
    with pytest.raises(ValidationError) as exc_info:
        ScanRequest(artifact_path=tmp_path)
    assert "must be a file" in str(exc_info.value)


def test_scan_request_invalid_policy_bundle_dir_raises(temp_artifact_file: Path, tmp_path: Path):
    with pytest.raises(ValidationError) as exc_info:
        ScanRequest(
            artifact_path=temp_artifact_file,
            policy_bundle_dir=tmp_path / "missing_bundle",
        )
    assert "Policy bundle directory does not exist" in str(exc_info.value)


def test_scan_request_invalid_csv_path_raises(temp_artifact_file: Path, tmp_path: Path):
    with pytest.raises(ValidationError) as exc_info:
        ScanRequest(
            artifact_path=temp_artifact_file,
            play_data_safety_csv_path=tmp_path / "missing.csv",
        )
    assert "Data Safety CSV file does not exist" in str(exc_info.value)


def test_scan_response_model(sample_report: ComplianceReport, tmp_path: Path):
    out_file = tmp_path / "report.json"
    out_file.write_text("{}", encoding="utf-8")

    exported = ExportedFile(
        format=OutputFormat.JSON,
        path=out_file,
        size_bytes=out_file.stat().st_size,
    )
    resp = ScanResponse(
        success=True,
        report=sample_report,
        exit_code=0,
        exported_files=(exported,),
        terminal_output="Scan passed.",
    )
    assert resp.success is True
    assert resp.exit_code == 0
    assert len(resp.exported_files) == 1
    assert resp.exported_files[0].format == OutputFormat.JSON
