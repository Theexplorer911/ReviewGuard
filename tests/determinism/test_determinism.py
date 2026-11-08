"""Tests for scanner determinism across independent runs."""

import io
import plistlib
import zipfile
import pytest
from reviewguard.domain.models import ScanLimits, ScanOptions
from reviewguard.scanning.archive.reader import SafeArchiveReader
from reviewguard.scanning.extractors.base import ExtractContext
from reviewguard.scanning.extractors.registry import get_extractors_for_platform
from reviewguard.scanning.views.ipa import AppBundleView
from reviewguard.version import scanner_version
from reviewguard.domain.models import ScanResult


def test_ipa_extraction_determinism():
    info = {
        "CFBundleIdentifier": "com.test.determinism",
        "CFBundleShortVersionString": "1.2.3",
        "CFBundleVersion": "100",
        "MinimumOSVersion": "14.0",
        "NSCameraUsageDescription": "Camera is used for scanning barcodes",
    }
    plist_bytes = plistlib.dumps(info)

    def run_pipeline() -> str:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("Payload/DetApp.app/Info.plist", plist_bytes)
        buf.seek(0)

        reader = SafeArchiveReader(buf, ScanLimits())
        view = AppBundleView(reader, ScanLimits())
        ctx = ExtractContext(
            artifact_sha256="0" * 64,
            artifact_kind="ipa",
            limits=ScanLimits(),
            archive_view=view,
        )

        all_obs = []
        all_gaps = []
        all_diags = list(reader.index.diagnostics)

        for ext in get_extractors_for_platform("ios"):
            out = ext.run(view, ctx)
            all_obs.extend(out.observations)
            all_gaps.extend(out.coverage_gaps)
            all_diags.extend(out.diagnostics)

        sorted_obs = tuple(sorted(all_obs, key=lambda o: (o.source_path, o.kind, o.locator, o.id)))
        sorted_gaps = tuple(sorted(all_gaps, key=lambda g: (g.locator, g.reason)))
        sorted_diags = tuple(sorted(all_diags, key=lambda d: (d.code, d.locator or "")))

        res = ScanResult(
            artifact_sha256="0" * 64,
            artifact_kind="ipa",
            scanner_version=scanner_version,
            observations=sorted_obs,
            coverage_gaps=sorted_gaps,
            diagnostics=sorted_diags,
        )
        return res.to_canonical_json()

    out1 = run_pipeline()
    out2 = run_pipeline()
    assert out1 == out2
    assert isinstance(out1, str)
    assert out1.endswith("\n")


def test_e2e_pipeline_determinism():
    """Verify determinism across the full pipeline for all E2E fixtures."""
    from pathlib import Path
    from reviewguard.domain.models import ScanLimits, ScanOptions
    from reviewguard.findings.engine import synthesize_findings
    from reviewguard.policy.engine import evaluate
    from reviewguard.policy.loader import load_bundle
    from reviewguard.reporting.assembler import assemble_compliance_report
    from reviewguard.reporting.serialization import verify_report_integrity
    from reviewguard.scanning.service import scan

    fixtures_dir = Path("fixtures/ipa/e2e")
    fixtures = [
        fixtures_dir / "missing_manifest.ipa",
        fixtures_dir / "valid_manifest.ipa",
        fixtures_dir / "malformed_manifest.ipa",
    ]

    bundle = load_bundle()
    options = ScanOptions(platform="ios", limits=ScanLimits())

    for fixture_path in fixtures:
        assert fixture_path.exists(), f"Fixture {fixture_path} not found"

        # Run 1
        scan1 = scan(fixture_path, options)
        eval1 = evaluate(scan1, bundle)
        findings1 = synthesize_findings(scan1, bundle, eval1)
        report1 = assemble_compliance_report(
            scan1,
            findings1,
            bundle,
            artifact_name=fixture_path.name,
            generated_at="2026-10-25T00:00:00Z",
            report_id="e2e-det-001",
        )

        # Run 2
        scan2 = scan(fixture_path, options)
        eval2 = evaluate(scan2, bundle)
        findings2 = synthesize_findings(scan2, bundle, eval2)
        report2 = assemble_compliance_report(
            scan2,
            findings2,
            bundle,
            artifact_name=fixture_path.name,
            generated_at="2026-10-25T00:00:00Z",
            report_id="e2e-det-001",
        )

        # 1. Compare artifact digest
        assert scan1.artifact_sha256 == scan2.artifact_sha256
        assert scan1.to_canonical_json() == scan2.to_canonical_json()

        # 2. Compare rule outcomes and applicability
        assert len(eval1) == len(eval2)
        for r1, r2 in zip(eval1, eval2):
            assert r1.rule_id == r2.rule_id
            assert r1.triggered == r2.triggered
            assert r1.applicability == r2.applicability
            assert r1.applicability_reason == r2.applicability_reason
            assert r1.evidence_status == r2.evidence_status
            assert r1.matched_observations == r2.matched_observations
            assert r1.gap_reasons == r2.gap_reasons

        # 3. Compare finding IDs, status, and evidence references
        assert len(findings1.findings) == len(findings2.findings)
        for f1, f2 in zip(findings1.findings, findings2.findings):
            assert f1.id == f2.id
            assert f1.status == f2.status
            assert f1.severity == f2.severity
            assert f1.rule_id == f2.rule_id
            assert [e.observation_id for e in f1.technical_evidence] == [e.observation_id for e in f2.technical_evidence]
            assert f1.policy_evidence == f2.policy_evidence

        # 4. Compare canonical substantive report and integrity hash
        assert report1.to_canonical_json() == report2.to_canonical_json()
        assert report1.metadata.integrity_hash == report2.metadata.integrity_hash
        assert verify_report_integrity(report1) is True
        assert verify_report_integrity(report2) is True


def test_android_e2e_pipeline_determinism():
    """Verify determinism across the full Android pipeline for APK E2E fixtures."""
    from pathlib import Path
    from reviewguard.domain.models import ScanLimits, ScanOptions
    from reviewguard.findings.engine import synthesize_findings
    from reviewguard.policy.engine import evaluate
    from reviewguard.policy.loader import load_bundle
    from reviewguard.reporting.assembler import assemble_compliance_report
    from reviewguard.reporting.serialization import verify_report_integrity
    from reviewguard.scanning.service import scan

    fixtures_dir = Path("tests/fixtures/apk/e2e")
    if not fixtures_dir.exists():
        fixtures_dir = Path("fixtures/apk/e2e")

    fixtures = [
        fixtures_dir / "minimal_valid.apk",
        fixtures_dir / "complex_valid.apk",
    ]

    bundle = load_bundle()
    options = ScanOptions(platform="android", limits=ScanLimits())

    for fixture_path in fixtures:
        assert fixture_path.exists(), f"Fixture {fixture_path} not found"

        # Run 1
        scan1 = scan(fixture_path, options)
        eval1 = evaluate(scan1, bundle)
        findings1 = synthesize_findings(scan1, bundle, eval1)
        report1 = assemble_compliance_report(
            scan1,
            findings1,
            bundle,
            artifact_name=fixture_path.name,
            generated_at="2026-10-29T12:00:00Z",
            report_id="e2e-and-det-001",
        )

        # Run 2
        scan2 = scan(fixture_path, options)
        eval2 = evaluate(scan2, bundle)
        findings2 = synthesize_findings(scan2, bundle, eval2)
        report2 = assemble_compliance_report(
            scan2,
            findings2,
            bundle,
            artifact_name=fixture_path.name,
            generated_at="2026-10-29T12:00:00Z",
            report_id="e2e-and-det-001",
        )

        # 1. Compare artifact digest and canonical scan result
        assert scan1.artifact_sha256 == scan2.artifact_sha256
        assert scan1.to_canonical_json() == scan2.to_canonical_json()

        # 2. Compare rule outcomes, status, and matched observations
        assert len(eval1) == len(eval2)
        for r1, r2 in zip(eval1, eval2):
            assert r1.rule_id == r2.rule_id
            assert r1.triggered == r2.triggered
            assert r1.applicability == r2.applicability
            assert r1.applicability_reason == r2.applicability_reason
            assert r1.evidence_status == r2.evidence_status
            assert r1.matched_observations == r2.matched_observations
            assert r1.gap_reasons == r2.gap_reasons

        # 3. Compare findings
        assert len(findings1.findings) == len(findings2.findings)
        for f1, f2 in zip(findings1.findings, findings2.findings):
            assert f1.id == f2.id
            assert f1.status == f2.status
            assert f1.severity == f2.severity
            assert f1.rule_id == f2.rule_id
            assert [e.observation_id for e in f1.technical_evidence] == [e.observation_id for e in f2.technical_evidence]

        # 4. Compare canonical substantive report and integrity hash
        assert report1.to_canonical_json() == report2.to_canonical_json()
        assert report1.metadata.integrity_hash == report2.metadata.integrity_hash
        assert verify_report_integrity(report1) is True
        assert verify_report_integrity(report2) is True

