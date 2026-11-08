"""Integration tests for ReviewGuard Application Layer against real artifact fixtures."""

from __future__ import annotations

from pathlib import Path
import pytest

from reviewguard.application.errors import ArtifactProcessingError
from reviewguard.application.models import OutputFormat, ScanRequest
from reviewguard.application.service import ScanApplicationService
from reviewguard.findings.models import FindingStatus
from reviewguard.reporting.models import ReportStatus
from reviewguard.reporting.serialization import verify_report_integrity


_IPA_FIXTURES = Path("fixtures/ipa/e2e")
_APK_FIXTURES = Path("fixtures/apk/e2e")

_VALID_IPA = _IPA_FIXTURES / "valid_manifest.ipa"
_MISSING_MANIFEST_IPA = _IPA_FIXTURES / "missing_manifest.ipa"
_MINIMAL_APK = _APK_FIXTURES / "minimal_valid.apk"
_COMPLEX_APK = _APK_FIXTURES / "complex_valid.apk"
_MALFORMED_APK = _APK_FIXTURES / "malformed_manifest.apk"

_VALID_DATA_SAFETY_CSV = """Question ID,Response,Response value,Answer requirement,Question label
q_data_collected,,TRUE,REQUIRED,Does your app collect or share user data?
q_location_approx,data_type_location_approx,TRUE,OPTIONAL,Approximate location
q_purpose_analytics,purpose_analytics,TRUE,SINGLE_CHOICE,Analytics purpose
"""

_INCOMPLETE_DATA_SAFETY_CSV = """Question ID,Response,Response value,Answer requirement,Question label
q_data_collected,,,REQUIRED,Does your app collect or share user data?
q_location_approx,data_type_location_approx,TRUE,OPTIONAL,Approximate location
"""


@pytest.fixture
def service() -> ScanApplicationService:
    return ScanApplicationService()


def test_ios_valid_manifest_full_pipeline(service: ScanApplicationService, tmp_path: Path):
    """Run full application pipeline on valid iOS IPA fixture."""
    assert _VALID_IPA.exists()
    out_dir = tmp_path / "exports"

    request = ScanRequest(
        artifact_path=_VALID_IPA,
        output_formats=(OutputFormat.TERMINAL, OutputFormat.JSON, OutputFormat.MARKDOWN, OutputFormat.HTML),
        output_dir=out_dir,
    )

    response = service.run_scan(request)

    assert response.success is True
    assert response.exit_code == 0
    assert response.report.metadata.platform == "ios"
    assert response.report.metadata.status == ReportStatus.COMPLETED_WITH_GAPS
    assert verify_report_integrity(response.report) is True
    assert response.terminal_output is not None
    assert len(response.exported_files) == 3

    # Check generated files exist and are not empty
    for f in response.exported_files:
        assert f.path.exists()
        assert f.size_bytes > 0


def test_ios_missing_manifest_inconclusive_finding(service: ScanApplicationService):
    """Run application pipeline on iOS IPA without privacy manifest.

    Must preserve 3-state applicability semantics: PRIV-IOS-001 is INCONCLUSIVE.
    """
    assert _MISSING_MANIFEST_IPA.exists()

    request = ScanRequest(
        artifact_path=_MISSING_MANIFEST_IPA,
        output_formats=(OutputFormat.TERMINAL,),
    )

    response = service.run_scan(request)

    assert response.success is True
    assert response.exit_code == 0
    assert response.report.summary.total_findings == 1
    assert response.report.summary.inconclusive_findings == 1
    assert response.report.summary.confirmed_findings == 0

    priv_findings = [f for f in response.report.findings if f.rule_id == "PRIV-IOS-001"]
    assert len(priv_findings) == 1
    assert priv_findings[0].status == FindingStatus.INCONCLUSIVE
    assert verify_report_integrity(response.report) is True


def test_android_minimal_apk_pipeline(service: ScanApplicationService):
    """Run application pipeline on minimal valid Android APK fixture without external CSV.

    When external Google Play Data Safety CSV is omitted, PRIV-AND-001 produces an INCONCLUSIVE finding.
    """
    assert _MINIMAL_APK.exists()

    request = ScanRequest(
        artifact_path=_MINIMAL_APK,
        output_formats=(OutputFormat.TERMINAL,),
    )

    response = service.run_scan(request)

    assert response.success is True
    assert response.exit_code == 0
    assert response.report.metadata.platform == "android"
    assert response.report.metadata.artifact_kind == "apk"
    assert response.report.metadata.status == ReportStatus.COMPLETED_WITH_GAPS
    assert any(g.locator == "data_safety_declaration" for g in response.report.coverage.coverage_gaps)
    
    # PRIV-AND-001 should be inconclusive due to missing external evidence
    priv_and = [f for f in response.report.findings if f.rule_id == "PRIV-AND-001"]
    assert len(priv_and) == 1
    assert priv_and[0].status == FindingStatus.INCONCLUSIVE
    assert verify_report_integrity(response.report) is True


def test_android_with_external_data_safety_csv(service: ScanApplicationService, tmp_path: Path):
    """Run application pipeline on Android APK with external Google Play Data Safety CSV."""
    assert _COMPLEX_APK.exists()
    csv_file = tmp_path / "play_data_safety.csv"
    csv_file.write_text(_VALID_DATA_SAFETY_CSV, encoding="utf-8")

    request = ScanRequest(
        artifact_path=_COMPLEX_APK,
        play_data_safety_csv_path=csv_file,
        output_formats=(OutputFormat.TERMINAL,),
    )

    response = service.run_scan(request)

    assert response.success is True
    assert response.exit_code == 0
    # Complete Data Safety declaration -> PRIV-AND-001 is satisfied, zero findings
    priv_and_findings = [f for f in response.report.findings if f.rule_id == "PRIV-AND-001"]
    assert len(priv_and_findings) == 0
    assert verify_report_integrity(response.report) is True


def test_android_with_incomplete_data_safety_csv_produces_confirmed_finding(
    service: ScanApplicationService,
    tmp_path: Path,
):
    """Run application pipeline with incomplete CSV -> triggers PRIV-AND-001 as CONFIRMED."""
    assert _COMPLEX_APK.exists()
    csv_file = tmp_path / "incomplete_data_safety.csv"
    csv_file.write_text(_INCOMPLETE_DATA_SAFETY_CSV, encoding="utf-8")

    request = ScanRequest(
        artifact_path=_COMPLEX_APK,
        play_data_safety_csv_path=csv_file,
        output_formats=(OutputFormat.TERMINAL,),
        fail_on_confirmed=True,
    )

    response = service.run_scan(request)

    assert response.success is True
    # Incomplete declaration -> CONFIRMED finding -> exit_code = 1
    assert response.exit_code == 1
    priv_and = [f for f in response.report.findings if f.rule_id == "PRIV-AND-001"]
    assert len(priv_and) == 1
    assert priv_and[0].status == FindingStatus.CONFIRMED
    assert priv_and[0].severity == "HIGH"
    assert verify_report_integrity(response.report) is True


def test_android_malformed_manifest_raises_typed_application_error(service: ScanApplicationService):
    """Malformed AndroidManifest.xml raises typed ArtifactProcessingError with code 23."""
    assert _MALFORMED_APK.exists()

    request = ScanRequest(
        artifact_path=_MALFORMED_APK,
        output_formats=(OutputFormat.TERMINAL,),
    )

    with pytest.raises(ArtifactProcessingError) as exc_info:
        service.run_scan(request)

    assert exc_info.value.code == "E_MANIFEST_UNREADABLE"
    assert exc_info.value.exit_code == 23
