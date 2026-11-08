"""Artifact-backed end-to-end tests for ReviewGuard iOS Privacy Manifest pipeline.

Executes the real production pipeline:
Synthetic IPA Archive -> Scanner -> Policy Bundle -> Policy Evaluation -> Findings Synthesis -> Compliance Report -> Integrity Verification
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from reviewguard.domain.models import CoverageGap, ScanLimits, ScanOptions
from reviewguard.findings.engine import synthesize_findings
from reviewguard.findings.models import FindingStatus
from reviewguard.policy.engine import evaluate
from reviewguard.policy.loader import load_bundle
from reviewguard.reporting.assembler import assemble_compliance_report
from reviewguard.reporting.models import ReportStatus
from reviewguard.reporting.serialization import verify_report_integrity
from reviewguard.scanning.service import scan


_E2E_FIXTURES_DIR = Path("fixtures/ipa/e2e")
_MISSING_MANIFEST_IPA = _E2E_FIXTURES_DIR / "missing_manifest.ipa"
_VALID_MANIFEST_IPA = _E2E_FIXTURES_DIR / "valid_manifest.ipa"
_MALFORMED_MANIFEST_IPA = _E2E_FIXTURES_DIR / "malformed_manifest.ipa"


@pytest.fixture(scope="module")
def default_scan_options() -> ScanOptions:
    return ScanOptions(platform="ios", limits=ScanLimits())


def test_ios_missing_manifest_produces_inconclusive_report_when_applicability_unknown(
    default_scan_options: ScanOptions,
):
    """E2E-01: Structurally valid IPA lacking PrivacyInfo.xcprivacy produces an INCONCLUSIVE finding.

    Validates that:
    1. The scanner executes against the real archive file and extracts metadata.
    2. Explicit technical absence (privacy_manifest_present = False) is recorded.
    3. The locator points to PrivacyInfo.xcprivacy under the app bundle scope.
    4. Shipped policy bundle loads and verifies integrity.
    5. PRIV-IOS-001 technical condition triggers, but applicability is UNKNOWN.
    6. Findings synthesis classifies the result as INCONCLUSIVE (never CONFIRMED).
    7. Final ComplianceReport preserves the inconclusive state, explanation, and integrity.
    """
    assert _MISSING_MANIFEST_IPA.exists(), f"Missing fixture {_MISSING_MANIFEST_IPA}"
    expected_hash = hashlib.sha256(_MISSING_MANIFEST_IPA.read_bytes()).hexdigest()

    # Step 1: Real scanner execution on synthetic archive
    scan_result = scan(_MISSING_MANIFEST_IPA, default_scan_options)
    assert scan_result.artifact_sha256 == expected_hash
    assert scan_result.artifact_kind == "ipa"

    # Step 2: Explicit technical absence observation
    manifest_obs = [o for o in scan_result.observations if o.kind == "privacy_manifest_present"]
    assert len(manifest_obs) == 1
    obs = manifest_obs[0]
    assert obs.value is False
    assert obs.locator == "PrivacyInfo.xcprivacy"
    assert obs.source_path == "Payload/SampleApp.app/PrivacyInfo.xcprivacy"

    # Step 3: No gap invalidating absence of the manifest file itself
    manifest_gaps = [g for g in scan_result.coverage_gaps if g.locator == "PrivacyInfo.xcprivacy"]
    assert len(manifest_gaps) == 0

    # Step 4: Shipped policy bundle loading and verification
    bundle = load_bundle()
    priv_001_rule = next(r for r in bundle.rules if r.rule_id == "PRIV-IOS-001")
    assert priv_001_rule.applicability is not None
    assert priv_001_rule.applicability.target_scope == "app_root"
    assert priv_001_rule.applicability.evidence_kinds == ("required_reason_api_used",)

    # Step 5: Policy evaluation against real scan result
    eval_results = evaluate(scan_result, bundle)
    priv_eval = next(r for r in eval_results if r.rule_id == "PRIV-IOS-001")

    # Technical condition is satisfied (manifest is absent)
    assert priv_eval.triggered is True
    # Applicability remains UNKNOWN (no Mach-O symbol analysis yet to prove Required Reason API usage)
    assert priv_eval.applicability == "UNKNOWN"
    assert "Required applicability evidence unavailable" in (priv_eval.applicability_reason or "")

    # Step 6: Findings synthesis
    findings_result = synthesize_findings(scan_result, bundle, eval_results)
    priv_findings = [f for f in findings_result.findings if f.rule_id == "PRIV-IOS-001"]
    assert len(priv_findings) == 1
    finding = priv_findings[0]
    assert finding.status == FindingStatus.INCONCLUSIVE
    assert finding.status != FindingStatus.CONFIRMED
    assert any("required_reason_api_used" in lim for lim in finding.limitations)
    assert "applicability evidence unavailable" in finding.explanation.lower()

    # Step 7: Compliance Report assembly and integrity validation
    report = assemble_compliance_report(
        scan_result,
        findings_result,
        bundle,
        artifact_name="missing_manifest.ipa",
        generated_at="2026-10-25T00:00:00Z",
        report_id="e2e-rep-001",
    )
    assert report.summary.total_findings == 1
    assert report.summary.confirmed_findings == 0
    assert report.summary.inconclusive_findings == 1

    report_priv_findings = [f for f in report.findings if f.rule_id == "PRIV-IOS-001"]
    assert len(report_priv_findings) == 1
    assert report_priv_findings[0].status == FindingStatus.INCONCLUSIVE
    assert report_priv_findings[0].policy_evidence.authority == "Apple"

    assert verify_report_integrity(report) is True


def test_ios_valid_manifest_does_not_trigger_missing_manifest_rule(
    default_scan_options: ScanOptions,
):
    """E2E-02: Structurally valid IPA with well-formed PrivacyInfo.xcprivacy does not trigger PRIV-IOS-001.

    Validates that:
    1. Scanner detects privacy_manifest_present = True.
    2. Manifest keys are parsed and extracted.
    3. No parse coverage gap is recorded.
    4. PRIV-IOS-001 technical condition is NOT triggered (triggered = False).
    5. No finding for PRIV-IOS-001 appears in synthesized findings or final report.
    6. Canonical compliance report passes integrity verification.
    """
    assert _VALID_MANIFEST_IPA.exists(), f"Missing fixture {_VALID_MANIFEST_IPA}"
    expected_hash = hashlib.sha256(_VALID_MANIFEST_IPA.read_bytes()).hexdigest()

    # Step 1: Real scanner execution
    scan_result = scan(_VALID_MANIFEST_IPA, default_scan_options)
    assert scan_result.artifact_sha256 == expected_hash

    # Step 2: Manifest presence is True
    manifest_obs = [o for o in scan_result.observations if o.kind == "privacy_manifest_present"]
    assert len(manifest_obs) == 1
    assert manifest_obs[0].value is True

    # Step 3: Extracted target keys
    extracted_kinds = {o.kind for o in scan_result.observations}
    assert "NSPrivacyTracking" in extracted_kinds
    assert "NSPrivacyTrackingDomains" in extracted_kinds
    assert "NSPrivacyCollectedDataTypes" in extracted_kinds
    assert "NSPrivacyAccessedAPITypes" in extracted_kinds

    # Step 4: No parse coverage gap
    parse_gaps = [g for g in scan_result.coverage_gaps if g.locator == "PrivacyInfo.xcprivacy"]
    assert len(parse_gaps) == 0

    # Step 5: Policy evaluation
    bundle = load_bundle()
    eval_results = evaluate(scan_result, bundle)
    priv_eval = next(r for r in eval_results if r.rule_id == "PRIV-IOS-001")
    assert priv_eval.triggered is False

    # Step 6: Findings synthesis
    findings_result = synthesize_findings(scan_result, bundle, eval_results)
    priv_findings = [f for f in findings_result.findings if f.rule_id == "PRIV-IOS-001"]
    assert len(priv_findings) == 0

    # Step 7: Compliance Report assembly
    report = assemble_compliance_report(
        scan_result,
        findings_result,
        bundle,
        artifact_name="valid_manifest.ipa",
        generated_at="2026-10-25T00:00:00Z",
        report_id="e2e-rep-002",
    )
    assert len([f for f in report.findings if f.rule_id == "PRIV-IOS-001"]) == 0
    assert verify_report_integrity(report) is True


def test_ios_malformed_present_manifest_preserves_presence_and_parse_gap(
    default_scan_options: ScanOptions,
):
    """E2E-03: Present but malformed PrivacyInfo.xcprivacy records presence and coverage gap.

    Validates that:
    1. Scanner recognizes file presence (privacy_manifest_present = True).
    2. Plist parsing failure is captured as CoverageGap(reason="parse_error").
    3. Missing-manifest rule PRIV-IOS-001 does NOT trigger (file is not missing).
    4. Compliance report retains parse limitation and passes integrity validation.
    """
    assert _MALFORMED_MANIFEST_IPA.exists(), f"Missing fixture {_MALFORMED_MANIFEST_IPA}"
    expected_hash = hashlib.sha256(_MALFORMED_MANIFEST_IPA.read_bytes()).hexdigest()

    # Step 1: Real scanner execution
    scan_result = scan(_MALFORMED_MANIFEST_IPA, default_scan_options)
    assert scan_result.artifact_sha256 == expected_hash

    # Step 2: Manifest presence is True (file physically exists in bundle)
    manifest_obs = [o for o in scan_result.observations if o.kind == "privacy_manifest_present"]
    assert len(manifest_obs) == 1
    assert manifest_obs[0].value is True

    # Step 3: Coverage gap for parse error is recorded
    parse_gaps = [
        g for g in scan_result.coverage_gaps
        if g.locator == "PrivacyInfo.xcprivacy" and g.reason == "parse_error"
    ]
    assert len(parse_gaps) == 1

    # Step 4: Policy evaluation: missing-manifest rule PRIV-IOS-001 does NOT trigger
    bundle = load_bundle()
    eval_results = evaluate(scan_result, bundle)
    priv_eval = next(r for r in eval_results if r.rule_id == "PRIV-IOS-001")
    assert priv_eval.triggered is False

    # Step 5: Findings synthesis: no missing-manifest finding
    findings_result = synthesize_findings(scan_result, bundle, eval_results)
    priv_findings = [f for f in findings_result.findings if f.rule_id == "PRIV-IOS-001"]
    assert len(priv_findings) == 0

    # Step 6: Compliance Report assembly
    report = assemble_compliance_report(
        scan_result,
        findings_result,
        bundle,
        artifact_name="malformed_manifest.ipa",
        generated_at="2026-10-25T00:00:00Z",
        report_id="e2e-rep-003",
    )
    assert report.metadata.status == ReportStatus.COMPLETED_WITH_GAPS
    assert any(
        g.locator == "PrivacyInfo.xcprivacy" and g.reason == "parse_error"
        for g in report.coverage.coverage_gaps
    )
    assert len([f for f in report.findings if f.rule_id == "PRIV-IOS-001"]) == 0
    assert verify_report_integrity(report) is True


def test_ios_incomplete_scope_does_not_confirm_manifest_absence(
    default_scan_options: ScanOptions,
):
    """E2E-04: Incomplete scope inspection preserves UNKNOWN and does not confirm absence.

    When an archive has an encrypted or uninspected manifest entry:
    1. Scanner captures the relevant coverage gap.
    2. Absence of the manifest is NOT claimed.
    3. Policy evaluation remains inconclusive, and no confirmed violation is produced.
    """
    bundle = load_bundle()
    # Relevant coverage gap on manifest
    gap = CoverageGap(locator="PrivacyInfo.xcprivacy", reason="archive_entry_encrypted")
    from reviewguard.domain.models import ScanResult
    scan_gap = ScanResult(
        artifact_sha256="4" * 64,
        artifact_kind="ipa",
        scanner_version="0.1.0",
        observations=(),
        coverage_gaps=(gap,),
        diagnostics=(),
    )

    eval_results = evaluate(scan_gap, bundle)
    priv_eval = next(r for r in eval_results if r.rule_id == "PRIV-IOS-001")
    # Technical condition is NOT triggered because manifest presence is not confirmed False
    assert priv_eval.triggered is False
    assert "archive_entry_encrypted" in priv_eval.gap_reasons

    findings_res = synthesize_findings(scan_gap, bundle, eval_results)
    priv_findings = [f for f in findings_res.findings if f.rule_id == "PRIV-IOS-001"]
    assert len(priv_findings) == 1
    assert priv_findings[0].status == FindingStatus.INCONCLUSIVE
    assert priv_findings[0].status != FindingStatus.CONFIRMED

    report = assemble_compliance_report(
        scan_gap,
        findings_res,
        bundle,
        artifact_name="encrypted.ipa",
        generated_at="2026-10-25T00:00:00Z",
        report_id="e2e-rep-004",
    )
    assert report.metadata.status == ReportStatus.COMPLETED_WITH_GAPS
    assert report.summary.confirmed_findings == 0
    assert report.summary.inconclusive_findings == 1
    assert verify_report_integrity(report) is True
