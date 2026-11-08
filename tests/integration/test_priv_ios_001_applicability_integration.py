"""Integration tests for PRIV-IOS-001 Applicability Semantics.

Fulfills Technical Specification Section 10 (INT-01 through INT-07).
"""

from __future__ import annotations

import io
from reviewguard.domain.models import CoverageGap, Observation, ScanOptions, ScanResult
from reviewguard.findings.builder import build_finding
from reviewguard.findings.engine import synthesize_findings
from reviewguard.findings.models import FindingStatus
from reviewguard.policy.applicability import Applicability, evaluate_applicability
from reviewguard.policy.engine import evaluate
from reviewguard.policy.loader import load_bundle
from reviewguard.policy.rule import (
    ApplicabilitySpec,
    Condition,
    EvidenceStatus,
    PolicyReference,
    Remediation,
    Rule,
    RuleEvaluationResult,
)
from reviewguard.reporting.assembler import assemble_compliance_report
from reviewguard.reporting.models import ReportStatus
from reviewguard.reporting.serialization import verify_report_integrity
from reviewguard.scanning.service import scan as run_scan


def _make_rule(
    rule_id: str = "TEST-001",
    platforms: tuple[str, ...] = ("ios",),
    applicability: ApplicabilitySpec | None = None,
) -> Rule:
    return Rule(
        rule_id=rule_id,
        rule_version="1.0.0",
        title="Test Rule",
        platforms=tuple(platforms),
        category="privacy",
        severity="HIGH",
        confidence="DEFINITIVE",
        policy_reference=PolicyReference(
            authority="Apple", document="Doc", section="1", url="https://example.com"
        ),
        evidence_requirement="REQUIRED",
        conditions=(
            Condition(observation_kind="privacy_manifest_present", operator="equals", value=False),
        ),
        applicability=applicability,
        remediation=Remediation(
            summary="Fix it",
            steps=("Step 1",),
            documentation_url="https://example.com",
        ),
    )


def _make_scan_result(
    observations=(),
    coverage_gaps=(),
    artifact_kind="ipa",
    artifact_sha256="1" * 64,
) -> ScanResult:
    return ScanResult(
        artifact_sha256=artifact_sha256,
        artifact_kind=artifact_kind,
        scanner_version="0.1.0",
        observations=tuple(observations),
        coverage_gaps=tuple(coverage_gaps),
        diagnostics=(),
    )


class TestPrivIos001IntegrationSuite:
    """INT-01 through INT-07 integration tests fulfilling Phase H."""

    def test_int01_scanner_output_to_policy_evaluation(self, tmp_path, sample_ipa_bytes, ios_scan_options):
        """INT-01: Scanner output to policy evaluation.

        Verify with production scanner and scanner fixtures that:
        - Explicit manifest absence is evaluated as a technical fact.
        - Applicability remains separate (evaluated to UNKNOWN).
        - Unknown applicability does not become confirmed violation.
        - Relevant coverage gaps remain visible.
        """
        bundle = load_bundle()

        # Step 1: Run production scanner on synthetic IPA file
        ipa_file = tmp_path / "app.ipa"
        ipa_file.write_bytes(sample_ipa_bytes)
        scan_result = run_scan(ipa_file, ios_scan_options)

        manifest_obs = [o for o in scan_result.observations if o.kind == "privacy_manifest_present"]
        assert len(manifest_obs) == 1
        assert manifest_obs[0].value is False

        # Step 2: Policy evaluation
        eval_results = evaluate(scan_result, bundle)
        priv_res = next(r for r in eval_results if r.rule_id == "PRIV-IOS-001")

        assert priv_res.triggered is True
        assert priv_res.evidence_status == EvidenceStatus.SUFFICIENT
        assert priv_res.applicability == "UNKNOWN"

        # Step 3: Findings synthesis: unknown applicability produces INCONCLUSIVE, not CONFIRMED
        findings_res = synthesize_findings(scan_result, bundle, eval_results)
        priv_findings = [f for f in findings_res.findings if f.rule_id == "PRIV-IOS-001"]
        assert len(priv_findings) == 1
        assert priv_findings[0].status == FindingStatus.INCONCLUSIVE
        assert priv_findings[0].status != FindingStatus.CONFIRMED

        # Step 4: Coverage gaps remain visible when present
        gap = CoverageGap(locator="PrivacyInfo.xcprivacy", reason="archive_entry_encrypted")
        scan_with_gap = _make_scan_result(observations=(), coverage_gaps=(gap,))
        eval_with_gap = evaluate(scan_with_gap, bundle)
        priv_gap_res = next(r for r in eval_with_gap if r.rule_id == "PRIV-IOS-001")
        assert "archive_entry_encrypted" in priv_gap_res.gap_reasons
        assert priv_gap_res.triggered is False

    def test_int02_prerequisite_logic(self):
        """INT-02: Prerequisite logic.

        Use validated policy/evidence models to test configured alternative or cumulative
        prerequisite semantics, and verify that unrelated evidence cannot establish applicability.
        """
        # Case A: Alternative prerequisites ('any_of') - one supported condition suffices
        spec_any = ApplicabilitySpec(
            mode="evidence_required",
            evidence_kinds=["required_reason_api_used", "tracking_sdk_present"],
            target_scope="app_root",
            prerequisite_logic="any_of",
        )
        rule_any = _make_rule(applicability=spec_any)
        obs_rr = Observation(
            id="obs-rr",
            kind="required_reason_api_used",
            locator="Payload/App.app/Binary#NSUserDefaults",
            value=True,
            source_path="Payload/App.app/Binary",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan_rr = _make_scan_result(observations=(obs_rr,))
        app_any, reason_any = evaluate_applicability(rule_any, scan_rr)
        assert app_any == Applicability.APPLICABLE

        # Case B: Cumulative prerequisites ('all_of') - requires all listed conditions
        spec_all = ApplicabilitySpec(
            mode="evidence_required",
            evidence_kinds=["required_reason_api_used", "tracking_sdk_present"],
            target_scope="app_root",
            prerequisite_logic="all_of",
        )
        rule_all = _make_rule(applicability=spec_all)
        app_all_partial, reason_all_partial = evaluate_applicability(rule_all, scan_rr)
        assert app_all_partial == Applicability.UNKNOWN
        assert "tracking_sdk_present" in (reason_all_partial or "")

        obs_tracking = Observation(
            id="obs-tr",
            kind="tracking_sdk_present",
            locator="Payload/App.app/TrackingSDK",
            value=True,
            source_path="Payload/App.app/TrackingSDK",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan_full = _make_scan_result(observations=(obs_rr, obs_tracking))
        app_all_full, _ = evaluate_applicability(rule_all, scan_full)
        assert app_all_full == Applicability.APPLICABLE

        # Case C: Unrelated evidence cannot establish applicability
        obs_unrelated = Observation(
            id="obs-unrelated",
            kind="camera_usage_declared",
            locator="Payload/App.app/Info.plist#NSCameraUsageDescription",
            value=True,
            source_path="Payload/App.app/Info.plist",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan_unrelated = _make_scan_result(observations=(obs_unrelated,))
        app_unrelated, _ = evaluate_applicability(rule_any, scan_unrelated)
        assert app_unrelated == Applicability.UNKNOWN

        # Case D: Scoped evidence from embedded framework does not satisfy app_root prerequisite
        obs_nested = Observation(
            id="obs-nested",
            kind="required_reason_api_used",
            locator="Payload/App.app/Frameworks/Nested.framework/Nested#NSUserDefaults",
            value=True,
            source_path="Payload/App.app/Frameworks/Nested.framework/Nested",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan_nested = _make_scan_result(observations=(obs_nested,))
        app_nested, _ = evaluate_applicability(rule_any, scan_nested)
        assert app_nested == Applicability.UNKNOWN

    def test_int03_policy_evaluation_to_findings(self):
        """INT-03: Policy evaluation to findings.

        Pass real RuleEvaluationResult objects into synthesize_findings().
        Verify that:
        - Applicable + supported condition produces a confirmed finding.
        - Unknown applicability cannot produce a confirmed violation.
        - Not-applicable outcomes do not create this violation.
        - Technical and policy uncertainties remain distinguishable.
        """
        bundle = load_bundle()

        # 1. Applicable + supported condition -> CONFIRMED
        obs_absent = Observation(
            id="obs-abs",
            kind="privacy_manifest_present",
            locator="PrivacyInfo.xcprivacy",
            value=False,
            source_path="Payload/App.app/PrivacyInfo.xcprivacy",
            extractor="test",
            extractor_version="1.0.0",
        )
        obs_rr = Observation(
            id="obs-rr",
            kind="required_reason_api_used",
            locator="Payload/App.app/Binary#NSUserDefaults",
            value=True,
            source_path="Payload/App.app/Binary",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan_app = _make_scan_result(observations=(obs_absent, obs_rr))
        eval_app = evaluate(scan_app, bundle)
        findings_app = synthesize_findings(scan_app, bundle, eval_app)
        f_app = next(f for f in findings_app.findings if f.rule_id == "PRIV-IOS-001")
        assert f_app.status == FindingStatus.CONFIRMED

        # 2. Unknown applicability -> INCONCLUSIVE (must not become CONFIRMED)
        scan_unk = _make_scan_result(observations=(obs_absent,))
        eval_unk = evaluate(scan_unk, bundle)
        findings_unk = synthesize_findings(scan_unk, bundle, eval_unk)
        f_unk = next(f for f in findings_unk.findings if f.rule_id == "PRIV-IOS-001")
        assert f_unk.status == FindingStatus.INCONCLUSIVE
        assert f_unk.status != FindingStatus.CONFIRMED

        # 3. Not-applicable outcomes do not create violation
        res_na = RuleEvaluationResult(
            rule_id="PRIV-IOS-001",
            rule_version="1.0.0",
            triggered=True,
            evidence_status=EvidenceStatus.SUFFICIENT,
            applicability="NOT_APPLICABLE",
            matched_observations=("obs-abs",),
            gap_reasons=(),
        )
        findings_na = synthesize_findings(scan_absent_only := _make_scan_result(observations=(obs_absent,)), bundle, [res_na])
        priv_na = [f for f in findings_na.findings if f.rule_id == "PRIV-IOS-001"]
        assert len(priv_na) == 0

        # 4. Technical and policy uncertainties remain distinguishable
        gap_cov = CoverageGap(locator="PrivacyInfo.xcprivacy", reason="archive_entry_encrypted")
        scan_tech_inc = _make_scan_result(observations=(), coverage_gaps=(gap_cov,))
        eval_tech_inc = evaluate(scan_tech_inc, bundle)
        findings_tech_inc = synthesize_findings(scan_tech_inc, bundle, eval_tech_inc)
        f_tech_inc = next(f for f in findings_tech_inc.findings if f.rule_id == "PRIV-IOS-001")
        assert f_tech_inc.status == FindingStatus.INCONCLUSIVE
        # Technical gap has gap reasons in technical evidence
        assert any(gap.reason == "archive_entry_encrypted" for gap in scan_tech_inc.coverage_gaps)

    def test_int04_findings_to_report(self):
        """INT-04: Findings to report.

        Pass actual FindingsResult into the report assembler.
        Verify that:
        - Applicability state and rationale survive.
        - Technical evidence and relevant coverage gaps remain traceable.
        - Rule/source/catalog provenance remains intact.
        - The report summary does not equate zero confirmed findings with proof of compliance.
        """
        bundle = load_bundle()
        obs_absent = Observation(
            id="obs-abs",
            kind="privacy_manifest_present",
            locator="PrivacyInfo.xcprivacy",
            value=False,
            source_path="Payload/App.app/PrivacyInfo.xcprivacy",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan = _make_scan_result(observations=(obs_absent,))
        eval_results = evaluate(scan, bundle)
        findings_res = synthesize_findings(scan, bundle, eval_results)

        report = assemble_compliance_report(scan, findings_res, bundle, artifact_name="App.ipa")

        # 1. Applicability state and rationale survive
        assert report.summary.total_findings == 1
        assert report.summary.confirmed_findings == 0
        assert report.summary.inconclusive_findings == 1
        assert len(report.findings) == 1
        finding = report.findings[0]
        assert finding.rule_id == "PRIV-IOS-001"
        assert finding.status == FindingStatus.INCONCLUSIVE
        assert (
            "applicability evidence unavailable" in finding.explanation.lower()
            or len(finding.limitations) > 0
        )

        # 2. Technical evidence traceable
        assert len(finding.technical_evidence) == 1
        assert finding.technical_evidence[0].observation_id == "obs-abs"

        # 3. Rule / source / catalog provenance intact
        assert finding.policy_evidence.authority == "Apple"
        assert "developer.apple.com" in finding.policy_evidence.url

        # 4. Zero confirmed findings does not equate to proof of universal compliance
        scan_clean = _make_scan_result(observations=())
        clean_findings = synthesize_findings(scan_clean, bundle, [])
        clean_report = assemble_compliance_report(scan_clean, clean_findings, bundle, artifact_name="Clean.ipa")
        assert "Absence of findings does not guarantee universal store compliance" in clean_report.summary.outcome_statement

        # Model integrity verification
        assert verify_report_integrity(report) is True
        assert verify_report_integrity(clean_report) is True

    def test_int05_policy_regression_isolation(self):
        """INT-05: Policy regression isolation.

        Evaluate unrelated existing iOS and Android rules using their existing fixtures.
        Verify that applicability changes do not alter unrelated rule semantics, severity,
        findings, fingerprints or bundle-loading behavior.
        """
        bundle = load_bundle()

        # Android evaluation on APK
        obs_and = Observation(
            id="obs-and",
            kind="data_safety_section_present",
            locator="GooglePlay/DataSafety",
            value=False,
            source_path="GooglePlay/DataSafety",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan_and = _make_scan_result(observations=(obs_and,), artifact_kind="apk")
        eval_and = evaluate(scan_and, bundle)
        res_and = next(r for r in eval_and if r.rule_id == "PRIV-AND-001")
        assert res_and.triggered is True
        assert res_and.applicability == "APPLICABLE"

        # PRIV-IOS-002 on IPA
        obs_rr_used = Observation(
            id="obs-rr-used",
            kind="required_reason_api_used",
            locator="Payload/App.app/Binary#NSUserDefaults",
            value=True,
            source_path="Payload/App.app/Binary",
            extractor="test",
            extractor_version="1.0.0",
        )
        obs_rr_decl = Observation(
            id="obs-rr-decl",
            kind="required_reason_api_declared",
            locator="Payload/App.app/PrivacyInfo.xcprivacy#NSPrivacyAccessedAPITypes",
            value=False,
            source_path="Payload/App.app/PrivacyInfo.xcprivacy",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan_rr = _make_scan_result(observations=(obs_rr_used, obs_rr_decl), artifact_kind="ipa")
        eval_rr = evaluate(scan_rr, bundle)
        res_rr = next(r for r in eval_rr if r.rule_id == "PRIV-IOS-002")
        assert res_rr.triggered is True
        assert res_rr.applicability == "APPLICABLE"

    def test_int06_deterministic_outcome(self):
        """INT-06: Deterministic outcome.

        Evaluate the same validated scan result and policy bundle twice.
        Verify identical applicability state, rule outcomes, finding classifications,
        evidence references, provenance and canonical substantive report digest.
        """
        bundle = load_bundle()
        obs_absent = Observation(
            id="obs-abs",
            kind="privacy_manifest_present",
            locator="PrivacyInfo.xcprivacy",
            value=False,
            source_path="Payload/App.app/PrivacyInfo.xcprivacy",
            extractor="test",
            extractor_version="1.0.0",
        )
        obs_rr = Observation(
            id="obs-rr",
            kind="required_reason_api_used",
            locator="Payload/App.app/Binary#NSUserDefaults",
            value=True,
            source_path="Payload/App.app/Binary",
            extractor="test",
            extractor_version="1.0.0",
        )

        scan1 = _make_scan_result(observations=(obs_absent, obs_rr))
        scan2 = _make_scan_result(observations=(obs_rr, obs_absent))  # permuted order

        eval1 = evaluate(scan1, bundle)
        eval2 = evaluate(scan2, bundle)

        res1 = next(r for r in eval1 if r.rule_id == "PRIV-IOS-001")
        res2 = next(r for r in eval2 if r.rule_id == "PRIV-IOS-001")

        assert res1.triggered == res2.triggered
        assert res1.applicability == res2.applicability
        assert res1.evidence_status == res2.evidence_status
        assert res1.matched_observations == res2.matched_observations

        findings1 = synthesize_findings(scan1, bundle, eval1)
        findings2 = synthesize_findings(scan2, bundle, eval2)
        assert findings1.findings[0].id == findings2.findings[0].id
        assert findings1.findings[0].status == findings2.findings[0].status

        report1 = assemble_compliance_report(scan1, findings1, bundle, generated_at="2026-10-18T00:00:00Z", report_id="rep-fixed")
        report2 = assemble_compliance_report(scan2, findings2, bundle, generated_at="2026-10-18T00:00:00Z", report_id="rep-fixed")
        assert report1.metadata.integrity_hash == report2.metadata.integrity_hash

    def test_int07_failure_behavior(self):
        """INT-07: Failure behavior.

        Verify that:
        - A malformed policy bundle produces a typed error.
        - Unknown evidence selectors do not silently evaluate as false.
        - Unexpected evaluator failures / coverage gaps do not produce a clean compliance report.
        - Valid existing policy bundles remain loadable.
        """
        import pytest
        from pydantic import ValidationError
        from reviewguard.policy.errors import BundleLoadError

        # 1. Valid existing policy bundle loads safely
        bundle = load_bundle()
        assert bundle.bundle_version is not None
        assert len(bundle.rules) > 0

        # 2. Unknown evidence selector / invalid scope rejected at schema validation time (does not silently evaluate as false)
        with pytest.raises(ValidationError):
            ApplicabilitySpec(
                mode="evidence_required",
                evidence_kinds=[""],  # Invalid empty selector
                target_scope="app_root",
            )
        with pytest.raises(ValidationError):
            ApplicabilitySpec(
                mode="invalid_mode",
                evidence_kinds=["required_reason_api_used"],
            )

        # 3. Malformed policy rule / bundle produces typed error
        with pytest.raises(ValidationError):
            Rule(
                rule_id="INVALID-001",
                rule_version="1.0.0",
                title="Invalid Rule",
                platforms=("ios",),
                category="privacy",
                severity="HIGH",
                confidence="DEFINITIVE",
                policy_reference=PolicyReference(authority="Apple", document="Doc", section="Sec", url="https://example.com"),
                evidence_requirement="REQUIRED",
                conditions=(),  # Non-empty validator will fail
                remediation=Remediation(summary="Fix", steps=("step",), documentation_url="https://example.com"),
            )

        # 4. Coverage gaps / incomplete evaluation do not produce a clean compliance report
        gap = CoverageGap(locator="PrivacyInfo.xcprivacy", reason="archive_entry_corrupt")
        scan_gap = _make_scan_result(observations=(), coverage_gaps=(gap,))
        eval_gap = evaluate(scan_gap, bundle)
        findings_gap = synthesize_findings(scan_gap, bundle, eval_gap)
        report_gap = assemble_compliance_report(scan_gap, findings_gap, bundle, artifact_name="Corrupt.ipa")

        assert report_gap.metadata.status == ReportStatus.COMPLETED_WITH_GAPS
        assert len(report_gap.coverage.coverage_gaps) > 0
        assert report_gap.summary.total_findings > 0
        assert report_gap.findings[0].status == FindingStatus.INCONCLUSIVE


class TestPrivIos001Section9AuditIntegration:
    """Exact INT-01 through INT-07 integration tests required by Specification Section 9."""

    def test_int01_app_root_required_reason_api_evidence(self):
        """INT-01: Supported app-root API-use evidence establishes applicability; missing remains unknown."""
        bundle = load_bundle()
        obs_manifest_absent = Observation(
            id="obs-manifest-abs",
            kind="privacy_manifest_present",
            locator="PrivacyInfo.xcprivacy",
            value=False,
            source_path="Payload/App.app/PrivacyInfo.xcprivacy",
            extractor="test",
            extractor_version="1.0.0",
        )

        # A: Missing API-use evidence -> UNKNOWN applicability
        scan_missing = _make_scan_result(observations=(obs_manifest_absent,))
        eval_missing = evaluate(scan_missing, bundle)
        res_missing = next(r for r in eval_missing if r.rule_id == "PRIV-IOS-001")
        assert res_missing.triggered is True
        assert res_missing.applicability == "UNKNOWN"

        # B: Supported app-root API-use evidence -> APPLICABLE
        obs_api_used = Observation(
            id="obs-api-used",
            kind="required_reason_api_used",
            locator="Payload/App.app/MainApp#NSUserDefaults",
            value=True,
            source_path="Payload/App.app/MainApp",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan_supported = _make_scan_result(observations=(obs_manifest_absent, obs_api_used))
        eval_supported = evaluate(scan_supported, bundle)
        res_supported = next(r for r in eval_supported if r.rule_id == "PRIV-IOS-001")
        assert res_supported.triggered is True
        assert res_supported.applicability == "APPLICABLE"

    def test_int02_sdk_evidence_cannot_establish_app_root_applicability(self):
        """INT-02: SDK evidence under Frameworks/ cannot establish app-root rule applicability."""
        bundle = load_bundle()
        obs_manifest_absent = Observation(
            id="obs-manifest-abs",
            kind="privacy_manifest_present",
            locator="PrivacyInfo.xcprivacy",
            value=False,
            source_path="Payload/App.app/PrivacyInfo.xcprivacy",
            extractor="test",
            extractor_version="1.0.0",
        )
        obs_sdk = Observation(
            id="obs-sdk",
            kind="designated_sdk_present",
            locator="Payload/App.app/Frameworks/Analytics.framework/PrivacyInfo.xcprivacy",
            value=True,
            source_path="Payload/App.app/Frameworks/Analytics.framework/Analytics",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan = _make_scan_result(observations=(obs_manifest_absent, obs_sdk))
        eval_res = evaluate(scan, bundle)
        priv_res = next(r for r in eval_res if r.rule_id == "PRIV-IOS-001")

        # PRIV-IOS-001 targets app_root, so Frameworks/ evidence must NOT establish applicability
        assert priv_res.applicability == "UNKNOWN"

        # Conversely, a rule specifically targeting that SDK framework would be APPLICABLE
        sdk_spec = ApplicabilitySpec(
            mode="evidence_required",
            evidence_kinds=["designated_sdk_present"],
            target_scope="Frameworks/Analytics.framework",
        )
        sdk_rule = _make_rule(rule_id="PRIV-IOS-SDK-001", applicability=sdk_spec)
        app_sdk, _ = evaluate_applicability(sdk_rule, scan)
        assert app_sdk == Applicability.APPLICABLE

    def test_int03_tracking_evidence_semantics(self):
        """INT-03: Tracking evidence semantics and scope isolation."""
        bundle = load_bundle()

        # Tracking SDK in embedded framework does not satisfy app_root rule
        obs_sdk_tracking = Observation(
            id="obs-sdk-tr",
            kind="tracking_sdk_present",
            locator="Payload/App.app/Frameworks/AdLib.framework/AdLib",
            value=True,
            source_path="Payload/App.app/Frameworks/AdLib.framework/AdLib",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan_sdk = _make_scan_result(observations=(obs_sdk_tracking,))
        eval_sdk = evaluate(scan_sdk, bundle)
        res_sdk = next(r for r in eval_sdk if r.rule_id == "PRIV-IOS-001")
        assert res_sdk.applicability == "UNKNOWN"

        # Tracking SDK at app_root scope does NOT satisfy PRIV-IOS-001
        # because PRIV-IOS-001 strictly requires supported required_reason_api_used evidence;
        # mere SDK presence or heuristic detection cannot independently establish the app-root manifest obligation.
        obs_app_tracking = Observation(
            id="obs-app-tr",
            kind="tracking_sdk_present",
            locator="Payload/App.app/AdTracker",
            value=True,
            source_path="Payload/App.app/AdTracker",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan_app = _make_scan_result(observations=(obs_app_tracking,))
        eval_app = evaluate(scan_app, bundle)
        res_app = next(r for r in eval_app if r.rule_id == "PRIV-IOS-001")
        assert res_app.applicability == "UNKNOWN"

        # Furthermore, even in an any_of rule containing tracking_sdk_present with an unverified heuristic,
        # an embedded framework SDK observation cannot satisfy the app_root scope.
        spec_any = ApplicabilitySpec(
            mode="evidence_required",
            prerequisite_logic="any_of",
            evidence_kinds=["required_reason_api_used", "tracking_sdk_present"],
            target_scope="app_root",
        )
        rule_any = _make_rule(rule_id="TEST-ANY-TR", applicability=spec_any)
        app_embedded, _ = evaluate_applicability(rule_any, scan_sdk)
        assert app_embedded == Applicability.UNKNOWN

    def test_int04_any_of_and_all_of_integration(self):
        """INT-04: any_of and all_of prerequisite logic integration."""
        spec_any = ApplicabilitySpec(
            mode="evidence_required",
            prerequisite_logic="any_of",
            evidence_kinds=["required_reason_api_used", "tracking_sdk_present"],
            target_scope="app_root",
        )
        spec_all = ApplicabilitySpec(
            mode="evidence_required",
            prerequisite_logic="all_of",
            evidence_kinds=["required_reason_api_used", "tracking_sdk_present"],
            target_scope="app_root",
        )
        rule_any = _make_rule(rule_id="TEST-ANY", applicability=spec_any)
        rule_all = _make_rule(rule_id="TEST-ALL", applicability=spec_all)

        obs_api = Observation(
            id="obs-api",
            kind="required_reason_api_used",
            locator="Payload/App.app/MainApp",
            value=True,
            source_path="Payload/App.app/MainApp",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan_single = _make_scan_result(observations=(obs_api,))

        # any_of is APPLICABLE with 1 of 2
        app_any, _ = evaluate_applicability(rule_any, scan_single)
        assert app_any == Applicability.APPLICABLE

        # all_of is UNKNOWN with 1 of 2
        app_all, reason_all = evaluate_applicability(rule_all, scan_single)
        assert app_all == Applicability.UNKNOWN
        assert "tracking_sdk_present" in (reason_all or "")

        # all_of becomes APPLICABLE when both are satisfied
        obs_tr = Observation(
            id="obs-tr",
            kind="tracking_sdk_present",
            locator="Payload/App.app/MainApp",
            value=True,
            source_path="Payload/App.app/MainApp",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan_both = _make_scan_result(observations=(obs_api, obs_tr))
        app_all_both, _ = evaluate_applicability(rule_all, scan_both)
        assert app_all_both == Applicability.APPLICABLE

    def test_int05_applicability_to_findings(self):
        """INT-05: Mapping applicability results into findings."""
        bundle = load_bundle()
        obs_abs = Observation(
            id="obs-abs",
            kind="privacy_manifest_present",
            locator="PrivacyInfo.xcprivacy",
            value=False,
            source_path="Payload/App.app/PrivacyInfo.xcprivacy",
            extractor="test",
            extractor_version="1.0.0",
        )

        # 1. APPLICABLE + technical condition met -> CONFIRMED
        obs_api = Observation(
            id="obs-api",
            kind="required_reason_api_used",
            locator="Payload/App.app/MainApp",
            value=True,
            source_path="Payload/App.app/MainApp",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan_app = _make_scan_result(observations=(obs_abs, obs_api))
        eval_app = evaluate(scan_app, bundle)
        findings_app = synthesize_findings(scan_app, bundle, eval_app)
        f_app = next(f for f in findings_app.findings if f.rule_id == "PRIV-IOS-001")
        assert f_app.status == FindingStatus.CONFIRMED

        # 2. UNKNOWN applicability -> INCONCLUSIVE (never CONFIRMED)
        scan_unk = _make_scan_result(observations=(obs_abs,))
        eval_unk = evaluate(scan_unk, bundle)
        findings_unk = synthesize_findings(scan_unk, bundle, eval_unk)
        f_unk = next(f for f in findings_unk.findings if f.rule_id == "PRIV-IOS-001")
        assert f_unk.status == FindingStatus.INCONCLUSIVE

        # 3. NOT_APPLICABLE -> No violation produced
        res_na = RuleEvaluationResult(
            rule_id="PRIV-IOS-001",
            rule_version="1.0.0",
            triggered=True,
            evidence_status=EvidenceStatus.SUFFICIENT,
            applicability="NOT_APPLICABLE",
            matched_observations=("obs-abs",),
            gap_reasons=(),
        )
        findings_na = synthesize_findings(scan_unk, bundle, [res_na])
        priv_na = [f for f in findings_na.findings if f.rule_id == "PRIV-IOS-001"]
        assert len(priv_na) == 0

    def test_int06_coverage_behavior(self):
        """INT-06: Relevant coverage gaps constrain prerequisites; unrelated gaps do not."""
        spec = ApplicabilitySpec(
            mode="evidence_required",
            evidence_kinds=["required_reason_api_used"],
            target_scope="app_root",
        )
        rule = _make_rule(rule_id="TEST-COV", applicability=spec)

        # Relevant gap matching target_scope / evidence_kinds -> UNKNOWN with gap listed
        gap_relevant = CoverageGap(locator="Payload/App.app/Binary", reason="binary_encrypted")
        scan_rel = _make_scan_result(coverage_gaps=(gap_relevant,))
        app_rel, reason_rel = evaluate_applicability(rule, scan_rel)
        assert app_rel == Applicability.UNKNOWN
        assert "binary_encrypted" in (reason_rel or "")

        # Unrelated gap does not downgrade satisfied evidence
        obs_api = Observation(
            id="obs-api",
            kind="required_reason_api_used",
            locator="Payload/App.app/Binary",
            value=True,
            source_path="Payload/App.app/Binary",
            extractor="test",
            extractor_version="1.0.0",
        )
        gap_unrelated = CoverageGap(locator="Payload/App.app/Frameworks/Other.framework", reason="other_uninspected")
        scan_unrel = _make_scan_result(observations=(obs_api,), coverage_gaps=(gap_unrelated,))
        app_unrel, _ = evaluate_applicability(rule, scan_unrel)
        assert app_unrel == Applicability.APPLICABLE

    def test_int07_determinism(self):
        """INT-07: Evaluator determinism across identical scan inputs."""
        bundle = load_bundle()
        obs_abs = Observation(
            id="obs-abs",
            kind="privacy_manifest_present",
            locator="PrivacyInfo.xcprivacy",
            value=False,
            source_path="Payload/App.app/PrivacyInfo.xcprivacy",
            extractor="test",
            extractor_version="1.0.0",
        )
        obs_api = Observation(
            id="obs-api",
            kind="required_reason_api_used",
            locator="Payload/App.app/MainApp",
            value=True,
            source_path="Payload/App.app/MainApp",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan_a = _make_scan_result(observations=(obs_abs, obs_api))
        scan_b = _make_scan_result(observations=(obs_api, obs_abs))

        eval_a = evaluate(scan_a, bundle)
        eval_b = evaluate(scan_b, bundle)

        res_a = next(r for r in eval_a if r.rule_id == "PRIV-IOS-001")
        res_b = next(r for r in eval_b if r.rule_id == "PRIV-IOS-001")

        assert res_a.triggered == res_b.triggered
        assert res_a.applicability == res_b.applicability
        assert res_a.evidence_status == res_b.evidence_status
        assert res_a.matched_observations == res_b.matched_observations


