"""Unit tests for ScanApplicationService."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest

from reviewguard.application.errors import (
    ArtifactNotFoundError,
    ArtifactProcessingError,
    IntegrityVerificationError,
    PolicyEvaluationError,
)
from reviewguard.application.models import OutputFormat, ScanRequest
from reviewguard.application.service import ScanApplicationService
from reviewguard.domain.errors import CorruptArtifactError, NoManifestError
from reviewguard.domain.models import ScanResult
from reviewguard.findings.models import FindingCounts
from reviewguard.reporting.models import (
    ComplianceReport,
    CoverageAndLimitations,
    ReportMetadata,
    ReportStatus,
    ReportSummary,
)


@pytest.fixture
def service() -> ScanApplicationService:
    return ScanApplicationService()


@pytest.fixture
def mock_report() -> ComplianceReport:
    meta = ReportMetadata(
        report_id="rep-unit-001",
        scan_id="scan-unit-001",
        platform="android",
        artifact_name="test.apk",
        artifact_sha256="c" * 64,
        artifact_kind="apk",
        scanner_version="0.1.0",
        policy_bundle_version="1.0.0",
        generated_at="2026-10-31T00:00:00Z",
        status=ReportStatus.COMPLETED,
        integrity_hash="d" * 64,
    )
    summary = ReportSummary(
        outcome_statement="Pass",
        total_findings=0,
        confirmed_findings=0,
        potential_findings=0,
        inconclusive_findings=0,
        has_critical_findings=False,
        coverage_statement="Coverage Complete",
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


def test_resolve_platform_hints(service: ScanApplicationService, tmp_path: Path):
    f = tmp_path / "app.unknown"
    f.touch()
    assert service.resolve_platform(f, "ios") == "ios"
    assert service.resolve_platform(f, "android") == "android"


def test_resolve_platform_extensions(service: ScanApplicationService, tmp_path: Path):
    ipa = tmp_path / "app.ipa"
    ipa.touch()
    apk = tmp_path / "app.apk"
    apk.touch()

    assert service.resolve_platform(ipa) == "ios"
    assert service.resolve_platform(apk) == "android"


def test_resolve_platform_unknown_fails(service: ScanApplicationService, tmp_path: Path):
    txt = tmp_path / "not_an_app.txt"
    txt.write_bytes(b"hello world")

    with pytest.raises(ArtifactProcessingError) as exc_info:
        service.resolve_platform(txt)
    assert exc_info.value.code == "E_UNSUPPORTED_TYPE"


def test_run_scan_nonexistent_artifact(service: ScanApplicationService, tmp_path: Path):
    req = MagicMock(spec=ScanRequest)
    req.artifact_path = tmp_path / "ghost.ipa"
    with pytest.raises(ArtifactNotFoundError):
        service.run_scan(req)


@patch("reviewguard.application.service.scan")
def test_run_scan_fatal_scan_error_maps_exit_code(
    mock_scan: MagicMock,
    service: ScanApplicationService,
    tmp_path: Path,
):
    apk = tmp_path / "bad.apk"
    apk.write_bytes(b"PK\x03\x04")

    mock_scan.side_effect = NoManifestError("Missing AndroidManifest.xml")
    req = ScanRequest(artifact_path=apk)

    with pytest.raises(ArtifactProcessingError) as exc_info:
        service.run_scan(req)
    assert exc_info.value.code == "E_NO_MANIFEST"
    assert exc_info.value.exit_code == 22


@patch("reviewguard.application.service.verify_report_integrity")
@patch("reviewguard.application.service.assemble_compliance_report")
@patch("reviewguard.application.service.synthesize_findings")
@patch("reviewguard.application.service.evaluate")
@patch("reviewguard.application.service.load_bundle")
@patch("reviewguard.application.service.scan")
def test_run_scan_exports_all_requested_formats(
    mock_scan: MagicMock,
    mock_load_bundle: MagicMock,
    mock_evaluate: MagicMock,
    mock_synthesize: MagicMock,
    mock_assemble: MagicMock,
    mock_verify: MagicMock,
    service: ScanApplicationService,
    mock_report: ComplianceReport,
    tmp_path: Path,
):
    apk = tmp_path / "good.apk"
    apk.write_bytes(b"PK\x03\x04")

    out_dir = tmp_path / "output"
    out_dir.mkdir()

    mock_scan.return_value = ScanResult(
        artifact_sha256="c" * 64,
        artifact_kind="apk",
        scanner_version="0.1.0",
        observations=(),
        coverage_gaps=(),
        diagnostics=(),
    )
    mock_load_bundle.return_value = MagicMock()
    mock_evaluate.return_value = ()
    mock_synthesize.return_value = MagicMock()
    mock_assemble.return_value = mock_report
    mock_verify.return_value = True

    req = ScanRequest(
        artifact_path=apk,
        output_formats=(
            OutputFormat.TERMINAL,
            OutputFormat.JSON,
            OutputFormat.MARKDOWN,
            OutputFormat.HTML,
            OutputFormat.BADGE,
        ),
        output_dir=out_dir,
    )

    resp = service.run_scan(req)
    assert resp.success is True
    assert resp.exit_code == 0
    assert resp.terminal_output is not None
    assert len(resp.exported_files) == 4

    exported_fmts = {f.format for f in resp.exported_files}
    assert exported_fmts == {
        OutputFormat.JSON,
        OutputFormat.MARKDOWN,
        OutputFormat.HTML,
        OutputFormat.BADGE,
    }

    for f in resp.exported_files:
        assert f.path.exists()
        assert f.size_bytes > 0


@patch("reviewguard.application.service.verify_report_integrity")
@patch("reviewguard.application.service.assemble_compliance_report")
@patch("reviewguard.application.service.synthesize_findings")
@patch("reviewguard.application.service.evaluate")
@patch("reviewguard.application.service.load_bundle")
@patch("reviewguard.application.service.scan")
def test_run_scan_integrity_failure_raises(
    mock_scan: MagicMock,
    mock_load_bundle: MagicMock,
    mock_evaluate: MagicMock,
    mock_synthesize: MagicMock,
    mock_assemble: MagicMock,
    mock_verify: MagicMock,
    service: ScanApplicationService,
    mock_report: ComplianceReport,
    tmp_path: Path,
):
    apk = tmp_path / "good.apk"
    apk.write_bytes(b"PK\x03\x04")

    mock_scan.return_value = ScanResult(
        artifact_sha256="c" * 64,
        artifact_kind="apk",
        scanner_version="0.1.0",
        observations=(),
        coverage_gaps=(),
        diagnostics=(),
    )
    mock_load_bundle.return_value = MagicMock()
    mock_evaluate.return_value = ()
    mock_synthesize.return_value = MagicMock()
    mock_assemble.return_value = mock_report
    mock_verify.return_value = False  # Integrity failure!

    req = ScanRequest(artifact_path=apk)
    with pytest.raises(IntegrityVerificationError):
        service.run_scan(req)
