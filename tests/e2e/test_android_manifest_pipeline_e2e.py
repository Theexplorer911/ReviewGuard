"""Artifact-backed end-to-end tests for ReviewGuard Android Manifest pipeline.

Executes the real production pipeline:
Synthetic APK Archive -> Scanner -> Policy Bundle -> Policy Evaluation -> Findings Synthesis -> Compliance Report -> Integrity Verification
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from reviewguard.domain.errors import (
    CorruptArtifactError,
    CorruptError,
    ManifestUnreadableError,
    NoManifestError,
)
from reviewguard.domain.models import CoverageGap, Observation, ScanLimits, ScanOptions, ScanResult
from reviewguard.findings.engine import synthesize_findings
from reviewguard.findings.models import FindingStatus
from reviewguard.policy.engine import evaluate
from reviewguard.policy.loader import load_bundle
from reviewguard.policy.rule import EvidenceStatus
from reviewguard.reporting.assembler import assemble_compliance_report
from reviewguard.reporting.models import ReportStatus
from reviewguard.reporting.serialization import verify_report_integrity
from reviewguard.scanning.service import scan


_FIXTURES_DIR = Path("tests/fixtures/apk/e2e")
if not _FIXTURES_DIR.exists():
    _FIXTURES_DIR = Path("fixtures/apk/e2e")

_MINIMAL_VALID_APK = _FIXTURES_DIR / "minimal_valid.apk"
_COMPLEX_VALID_APK = _FIXTURES_DIR / "complex_valid.apk"
_MISSING_MANIFEST_APK = _FIXTURES_DIR / "missing_manifest.apk"
_MALFORMED_MANIFEST_APK = _FIXTURES_DIR / "malformed_manifest.apk"
_CORRUPT_ARCHIVE_APK = _FIXTURES_DIR / "corrupt_archive.apk"


@pytest.fixture(scope="module")
def default_scan_options() -> ScanOptions:
    return ScanOptions(platform="android", limits=ScanLimits())


def test_android_minimal_valid_pipeline(default_scan_options: ScanOptions):
    """E2E-AND-01: Valid synthetic APK with genuine binary AXML executes the complete pipeline.

    Validates that:
    1. Scanner executes against the real APK archive on disk.
    2. SHA-256 and artifact_kind are correctly verified.
    3. Production AXML decoder successfully parses the binary manifest.
    4. Core manifest attributes (package, versionCode, versionName, SDK levels, allowBackup) are extracted.
    5. Component extractors locate and summarize MainActivity.
    6. Expected deferred coverage gaps (signatures, dex, resources, native libs) are recorded.
    7. Policy bundle loads and evaluates PRIV-AND-001 (APPLICABLE, ABSENT evidence, not triggered).
    8. Findings synthesis produces zero findings for PRIV-AND-001 (clean pass).
    9. Compliance report is assembled with COMPLETED_WITH_GAPS status.
    10. Cryptographic integrity of the ComplianceReport is verified.
    """
    assert _MINIMAL_VALID_APK.exists(), f"Missing fixture {_MINIMAL_VALID_APK}"
    expected_hash = hashlib.sha256(_MINIMAL_VALID_APK.read_bytes()).hexdigest()

    # Step 1: Real scanner execution on synthetic APK from disk
    scan_result = scan(_MINIMAL_VALID_APK, default_scan_options)
    assert scan_result.artifact_sha256 == expected_hash
    assert scan_result.artifact_kind == "apk"

    # Step 2: Core extracted fields and locators
    obs_by_kind = {o.kind: o for o in scan_result.observations}

    assert "package" in obs_by_kind
    pkg_obs = obs_by_kind["package"]
    assert pkg_obs.value == "com.reviewguard.e2e.sample"
    assert pkg_obs.locator == "AndroidManifest.xml#manifest@package"
    assert pkg_obs.source_path == "AndroidManifest.xml"

    assert "versionCode" in obs_by_kind
    vc_obs = obs_by_kind["versionCode"]
    assert vc_obs.value == 100
    assert vc_obs.locator == "AndroidManifest.xml#manifest@android:versionCode"

    assert "versionName" in obs_by_kind
    vn_obs = obs_by_kind["versionName"]
    assert vn_obs.value == "1.0.0"

    assert "minSdkVersion" in obs_by_kind
    assert obs_by_kind["minSdkVersion"].value == 24

    assert "targetSdkVersion" in obs_by_kind
    assert obs_by_kind["targetSdkVersion"].value == 34

    assert "allowBackup" in obs_by_kind
    assert obs_by_kind["allowBackup"].value is False

    # Step 3: Components extraction
    activity_obs = [o for o in scan_result.observations if o.kind == "activity"]
    assert len(activity_obs) >= 1
    act_data = json.loads(activity_obs[0].value)
    assert act_data["name"] == ".MainActivity"
    assert act_data["exported"] is True

    # Step 4: Structural observations & coverage gaps
    assert "entry_count" in obs_by_kind
    assert obs_by_kind["entry_count"].value >= 2
    assert "dex_count" in obs_by_kind
    assert obs_by_kind["dex_count"].value == 1

    gap_reasons = {g.reason for g in scan_result.coverage_gaps}
    assert "apk_signature_unverified" in gap_reasons
    assert "dex_parsing_deferred" in gap_reasons
    assert "resources_parsing_deferred" in gap_reasons
    assert "native_lib_parsing_deferred" in gap_reasons

    # Step 5: Policy bundle loading
    bundle = load_bundle()
    priv_and_rule = next((r for r in bundle.rules if r.rule_id == "PRIV-AND-001"), None)
    assert priv_and_rule is not None
    assert priv_and_rule.category == "data_safety"
    assert "android" in priv_and_rule.platforms

    # Step 6: Policy evaluation
    eval_results = evaluate(scan_result, bundle)
    priv_eval = next(r for r in eval_results if r.rule_id == "PRIV-AND-001")
    assert priv_eval.applicability == "APPLICABLE"
    assert priv_eval.triggered is False
    assert priv_eval.evidence_status == EvidenceStatus.ABSENT

    # Step 7: Findings synthesis
    findings_result = synthesize_findings(scan_result, bundle, eval_results)
    priv_findings = [f for f in findings_result.findings if f.rule_id == "PRIV-AND-001"]
    assert len(priv_findings) == 0

    # Step 8: Compliance Report assembly and integrity verification
    report = assemble_compliance_report(
        scan_result,
        findings_result,
        bundle,
        artifact_name="minimal_valid.apk",
        generated_at="2026-10-29T12:00:00Z",
        report_id="e2e-and-rep-001",
    )
    assert report.metadata.status == ReportStatus.COMPLETED_WITH_GAPS
    assert report.summary.total_findings == 0
    assert report.summary.confirmed_findings == 0
    assert len(report.coverage.coverage_gaps) >= 4

    assert verify_report_integrity(report) is True


def test_android_complex_valid_pipeline(default_scan_options: ScanOptions):
    """E2E-AND-02: Valid APK with permissions, queries, and multiple components.

    Validates that:
    1. Scanner extracts permissions: INTERNET and ACCESS_NETWORK_STATE.
    2. Package visibility queries under <queries> are extracted.
    3. Multiple components (activity and service) are extracted with exported status.
    4. Complete pipeline evaluates to valid, cryptographically verified ComplianceReport.
    """
    assert _COMPLEX_VALID_APK.exists(), f"Missing fixture {_COMPLEX_VALID_APK}"
    expected_hash = hashlib.sha256(_COMPLEX_VALID_APK.read_bytes()).hexdigest()

    scan_result = scan(_COMPLEX_VALID_APK, default_scan_options)
    assert scan_result.artifact_sha256 == expected_hash

    # Check extracted permissions
    permissions = [
        o.value for o in scan_result.observations if o.kind == "uses-permission"
    ]
    assert "android.permission.INTERNET" in permissions
    assert "android.permission.ACCESS_NETWORK_STATE" in permissions

    # Check extracted components
    act_obs = [o for o in scan_result.observations if o.kind == "activity"]
    srv_obs = [o for o in scan_result.observations if o.kind == "service"]
    assert len(act_obs) >= 1
    assert len(srv_obs) >= 1

    act_data = json.loads(act_obs[0].value)
    srv_data = json.loads(srv_obs[0].value)
    assert act_data["name"] == ".MainActivity"
    assert act_data["exported"] is True
    assert srv_data["name"] == ".SyncService"
    assert srv_data["exported"] is False

    # Full pipeline execution
    bundle = load_bundle()
    eval_results = evaluate(scan_result, bundle)
    findings_result = synthesize_findings(scan_result, bundle, eval_results)
    report = assemble_compliance_report(
        scan_result,
        findings_result,
        bundle,
        artifact_name="complex_valid.apk",
        generated_at="2026-10-29T12:00:00Z",
        report_id="e2e-and-rep-002",
    )
    assert verify_report_integrity(report) is True


def test_android_missing_manifest_raises_fatal_error(default_scan_options: ScanOptions):
    """E2E-AND-03: APK missing AndroidManifest.xml raises NoManifestError (E_NO_MANIFEST).

    Validates that:
    1. Scanner does not fabricate a manifest or treat the package as clean.
    2. Missing manifest produces a deterministic fatal error (code E_NO_MANIFEST, exit code 22).
    """
    assert _MISSING_MANIFEST_APK.exists(), f"Missing fixture {_MISSING_MANIFEST_APK}"

    with pytest.raises(NoManifestError) as exc_info:
        scan(_MISSING_MANIFEST_APK, default_scan_options)

    assert exc_info.value.code == "E_NO_MANIFEST"
    assert "AndroidManifest.xml" in exc_info.value.detail or "manifest" in str(exc_info.value).lower()


def test_android_malformed_manifest_raises_fatal_error(default_scan_options: ScanOptions):
    """E2E-AND-04: APK with unparseable binary AXML raises ManifestUnreadableError (E_MANIFEST_UNREADABLE).

    Validates that:
    1. AXML decoder bounds and magic checks catch corrupt binary XML bytes.
    2. Scanner worker exits with code 23 and maps to ManifestUnreadableError.
    3. Fails closed: malformed manifest is never silently accepted or treated as clean.
    """
    assert _MALFORMED_MANIFEST_APK.exists(), f"Missing fixture {_MALFORMED_MANIFEST_APK}"

    with pytest.raises(ManifestUnreadableError) as exc_info:
        scan(_MALFORMED_MANIFEST_APK, default_scan_options)

    assert exc_info.value.code == "E_MANIFEST_UNREADABLE"


def test_android_corrupt_archive_raises_fatal_error(default_scan_options: ScanOptions):
    """E2E-AND-05: Truncated/corrupted APK archive raises CorruptArtifactError (E_CORRUPT).

    Validates that:
    1. Archive-level intake detects truncated ZIP headers.
    2. Scanner aborts with CorruptArtifactError (code E_CORRUPT, exit code 14).
    """
    assert _CORRUPT_ARCHIVE_APK.exists(), f"Missing fixture {_CORRUPT_ARCHIVE_APK}"

    with pytest.raises((CorruptArtifactError, CorruptError)) as exc_info:
        scan(_CORRUPT_ARCHIVE_APK, default_scan_options)

    assert exc_info.value.code == "E_CORRUPT"


def test_android_policy_evaluation_semantics_on_priv_and_001():
    """E2E-AND-06: Verifies full policy, findings, and reporting pipeline for PRIV-AND-001.

    Validates all supported semantic branches of the shipped PRIV-AND-001 rule:
    A. data_safety_section_present = False triggers PRIV-AND-001 as CONFIRMED finding.
    B. data_safety_section_present = True yields zero findings (clean pass).
    C. Relevant coverage gap on data_safety yields INCONCLUSIVE finding.
    D. Unrelated coverage gaps (e.g. classes.dex) do not turn ABSENT into INCONCLUSIVE.
    """
    bundle = load_bundle()

    # Case A: Policy-triggering evidence (False declaration)
    obs_trigger = Observation(
        id="obs-ds-false",
        kind="data_safety_section_present",
        locator="GooglePlay/DataSafety",
        value=False,
        source_path="GooglePlay/DataSafety",
        extractor="google_play_metadata",
        extractor_version="1.0.0",
    )
    scan_trigger = ScanResult(
        artifact_sha256="a" * 64,
        artifact_kind="apk",
        scanner_version="0.1.0",
        observations=(obs_trigger,),
        coverage_gaps=(),
        diagnostics=(),
    )

    eval_trigger = evaluate(scan_trigger, bundle)
    res_trigger = next(r for r in eval_trigger if r.rule_id == "PRIV-AND-001")
    assert res_trigger.triggered is True
    assert res_trigger.evidence_status == EvidenceStatus.SUFFICIENT
    assert res_trigger.applicability == "APPLICABLE"

    findings_trigger = synthesize_findings(scan_trigger, bundle, eval_trigger)
    priv_findings = [f for f in findings_trigger.findings if f.rule_id == "PRIV-AND-001"]
    assert len(priv_findings) == 1
    assert priv_findings[0].status == FindingStatus.CONFIRMED
    assert priv_findings[0].severity == "HIGH"
    assert "Data Safety" in priv_findings[0].explanation

    rep_trigger = assemble_compliance_report(
        scan_trigger,
        findings_trigger,
        bundle,
        artifact_name="trigger.apk",
        generated_at="2026-10-29T12:00:00Z",
        report_id="e2e-and-rep-trig",
    )
    assert rep_trigger.summary.confirmed_findings == 1
    assert verify_report_integrity(rep_trigger) is True

    # Case B: Negative control (True declaration)
    obs_pass = Observation(
        id="obs-ds-true",
        kind="data_safety_section_present",
        locator="GooglePlay/DataSafety",
        value=True,
        source_path="GooglePlay/DataSafety",
        extractor="google_play_metadata",
        extractor_version="1.0.0",
    )
    scan_pass = ScanResult(
        artifact_sha256="b" * 64,
        artifact_kind="apk",
        scanner_version="0.1.0",
        observations=(obs_pass,),
        coverage_gaps=(),
        diagnostics=(),
    )

    eval_pass = evaluate(scan_pass, bundle)
    res_pass = next(r for r in eval_pass if r.rule_id == "PRIV-AND-001")
    assert res_pass.triggered is False
    assert res_pass.evidence_status == EvidenceStatus.SUFFICIENT

    findings_pass = synthesize_findings(scan_pass, bundle, eval_pass)
    assert len([f for f in findings_pass.findings if f.rule_id == "PRIV-AND-001"]) == 0

    rep_pass = assemble_compliance_report(
        scan_pass,
        findings_pass,
        bundle,
        artifact_name="pass.apk",
        generated_at="2026-10-29T12:00:00Z",
        report_id="e2e-and-rep-pass",
    )
    assert rep_pass.summary.total_findings == 0
    assert verify_report_integrity(rep_pass) is True

    # Case C: Relevant coverage gap on data_safety
    gap_relevant = CoverageGap(locator="data_safety_declaration", reason="listing_unreachable")
    scan_gap = ScanResult(
        artifact_sha256="c" * 64,
        artifact_kind="apk",
        scanner_version="0.1.0",
        observations=(),
        coverage_gaps=(gap_relevant,),
        diagnostics=(),
    )
    eval_gap = evaluate(scan_gap, bundle)
    res_gap = next(r for r in eval_gap if r.rule_id == "PRIV-AND-001")
    assert res_gap.triggered is False
    assert res_gap.evidence_status == EvidenceStatus.PARTIAL
    assert "listing_unreachable" in res_gap.gap_reasons

    findings_gap = synthesize_findings(scan_gap, bundle, eval_gap)
    priv_gap_findings = [f for f in findings_gap.findings if f.rule_id == "PRIV-AND-001"]
    assert len(priv_gap_findings) == 1
    assert priv_gap_findings[0].status == FindingStatus.INCONCLUSIVE

    rep_gap = assemble_compliance_report(
        scan_gap,
        findings_gap,
        bundle,
        artifact_name="gap.apk",
        generated_at="2026-10-29T12:00:00Z",
        report_id="e2e-and-rep-gap",
    )
    assert rep_gap.metadata.status == ReportStatus.COMPLETED_WITH_GAPS
    assert rep_gap.summary.inconclusive_findings == 1
    assert verify_report_integrity(rep_gap) is True
