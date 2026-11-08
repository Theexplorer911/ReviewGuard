"""Integration tests for iOS Privacy Manifest evidence contract across scanner, policy, and findings."""

import pytest
from reviewguard.domain.gaps import ENCRYPTED_ENTRY, PARSE_ERROR
from reviewguard.domain.models import CoverageGap, Observation, ScanLimits, ScanResult
from reviewguard.findings.builder import build_finding
from reviewguard.findings.models import FindingStatus
from reviewguard.policy.engine import evaluate
from reviewguard.policy.loader import load_bundle
from reviewguard.policy.rule import EvidenceStatus


@pytest.fixture
def policy_bundle():
    return load_bundle()


def _make_scan_result(observations=(), coverage_gaps=()):
    return ScanResult(
        artifact_sha256="1" * 64,
        artifact_kind="ipa",
        scanner_version="0.1.0",
        observations=tuple(observations),
        coverage_gaps=tuple(coverage_gaps),
        diagnostics=(),
    )


class TestIosPrivacyManifestContractIntegration:
    def test_explicit_absence_with_unknown_applicability_produces_inconclusive_finding(self, policy_bundle):
        """When scope is complete and manifest is absent but applicability is unproven, produces INCONCLUSIVE finding."""
        obs = Observation(
            id="obs-manifest-absent",
            kind="privacy_manifest_present",
            locator="PrivacyInfo.xcprivacy",
            value=False,
            source_path="Payload/App.app/PrivacyInfo.xcprivacy",
            extractor="ios_privacy_manifest",
            extractor_version="1.0.0",
        )
        scan = _make_scan_result(observations=[obs])

        eval_results = evaluate(scan, policy_bundle)
        priv_result = next(r for r in eval_results if r.rule_id == "PRIV-IOS-001")

        assert priv_result.triggered is True
        assert priv_result.evidence_status == EvidenceStatus.SUFFICIENT
        assert priv_result.applicability == "UNKNOWN"
        assert priv_result.matched_observations == ("obs-manifest-absent",)

        # Synthesize finding
        rule = next(r for r in policy_bundle.rules if r.rule_id == "PRIV-IOS-001")
        finding = build_finding(rule, priv_result, {obs.id: obs})

        assert finding is not None
        assert finding.status == FindingStatus.INCONCLUSIVE
        assert finding.severity == "HIGH"
        assert len(finding.technical_evidence) == 1
        assert finding.technical_evidence[0].locator == "PrivacyInfo.xcprivacy"
        assert "PrivacyInfo.xcprivacy" in finding.remediation.summary

    def test_explicit_absence_with_supported_applicability_produces_confirmed_finding(self, policy_bundle):
        """When scope is complete, manifest is absent, and applicability evidence exists, triggers CONFIRMED finding."""
        obs = Observation(
            id="obs-manifest-absent",
            kind="privacy_manifest_present",
            locator="PrivacyInfo.xcprivacy",
            value=False,
            source_path="Payload/App.app/PrivacyInfo.xcprivacy",
            extractor="ios_privacy_manifest",
            extractor_version="1.0.0",
        )
        obs_rr = Observation(
            id="obs-rr-used",
            kind="required_reason_api_used",
            locator="Payload/App.app/Binary#NSUserDefaults",
            value=True,
            source_path="Payload/App.app/Binary",
            extractor="symbol_detector",
            extractor_version="1.0.0",
        )
        scan = _make_scan_result(observations=[obs, obs_rr])

        eval_results = evaluate(scan, policy_bundle)
        priv_result = next(r for r in eval_results if r.rule_id == "PRIV-IOS-001")

        assert priv_result.triggered is True
        assert priv_result.evidence_status == EvidenceStatus.SUFFICIENT
        assert priv_result.applicability == "APPLICABLE"
        assert priv_result.matched_observations == ("obs-manifest-absent",)

        # Synthesize finding
        rule = next(r for r in policy_bundle.rules if r.rule_id == "PRIV-IOS-001")
        finding = build_finding(rule, priv_result, {obs.id: obs, obs_rr.id: obs_rr})

        assert finding is not None
        assert finding.status == FindingStatus.CONFIRMED
        assert finding.severity == "HIGH"
        assert len(finding.technical_evidence) == 1
        assert finding.technical_evidence[0].locator == "PrivacyInfo.xcprivacy"
        assert "PrivacyInfo.xcprivacy" in finding.remediation.summary

    def test_explicit_presence_produces_clean_compliance(self, policy_bundle):
        """When manifest is present, PRIV-IOS-001 does not trigger (clean pass)."""
        obs = Observation(
            id="obs-manifest-present",
            kind="privacy_manifest_present",
            locator="PrivacyInfo.xcprivacy",
            value=True,
            source_path="Payload/App.app/PrivacyInfo.xcprivacy",
            extractor="ios_privacy_manifest",
            extractor_version="1.0.0",
        )
        scan = _make_scan_result(observations=[obs])

        eval_results = evaluate(scan, policy_bundle)
        priv_result = next(r for r in eval_results if r.rule_id == "PRIV-IOS-001")

        assert priv_result.triggered is False
        assert priv_result.evidence_status == EvidenceStatus.SUFFICIENT
        assert len(priv_result.matched_observations) == 0

        rule = next(r for r in policy_bundle.rules if r.rule_id == "PRIV-IOS-001")
        finding = build_finding(rule, priv_result, {obs.id: obs})
        assert finding is None

    def test_missing_evidence_is_not_confused_with_negative_fact(self, policy_bundle):
        """When scope is incomplete, uncertainty is preserved as INCONCLUSIVE, not CONFIRMED or clean."""
        gap = CoverageGap(locator="PrivacyInfo.xcprivacy", reason=ENCRYPTED_ENTRY)
        # Incomplete scope: NO privacy_manifest_present observation emitted
        scan = _make_scan_result(observations=[], coverage_gaps=[gap])

        eval_results = evaluate(scan, policy_bundle)
        priv_result = next(r for r in eval_results if r.rule_id == "PRIV-IOS-001")

        # Crucial invariant: Rule did NOT trigger as a confirmed violation
        assert priv_result.triggered is False
        # But evidence is classified as PARTIAL due to the relevant coverage gap
        assert priv_result.evidence_status == EvidenceStatus.PARTIAL
        assert ENCRYPTED_ENTRY in priv_result.gap_reasons

        # Findings builder MUST synthesize an INCONCLUSIVE finding, not clean pass
        rule = next(r for r in policy_bundle.rules if r.rule_id == "PRIV-IOS-001")
        finding = build_finding(rule, priv_result, {})

        assert finding is not None
        assert finding.status == FindingStatus.INCONCLUSIVE
        assert ENCRYPTED_ENTRY in finding.limitations
        assert "inconclusive" in finding.explanation.lower()

    def test_manifest_present_with_parse_error_retains_presence(self, policy_bundle):
        """When manifest exists but parsing fails, presence is established and parse gap is recorded."""
        obs = Observation(
            id="obs-manifest-present",
            kind="privacy_manifest_present",
            locator="PrivacyInfo.xcprivacy",
            value=True,
            source_path="Payload/App.app/PrivacyInfo.xcprivacy",
            extractor="ios_privacy_manifest",
            extractor_version="1.0.0",
        )
        gap = CoverageGap(locator="PrivacyInfo.xcprivacy", reason=PARSE_ERROR)
        scan = _make_scan_result(observations=[obs], coverage_gaps=[gap])

        eval_results = evaluate(scan, policy_bundle)
        priv_result = next(r for r in eval_results if r.rule_id == "PRIV-IOS-001")

        # Manifest exists, so the negative fact (manifest missing) did not trigger
        assert priv_result.triggered is False
        assert priv_result.evidence_status == EvidenceStatus.PARTIAL
        assert PARSE_ERROR in priv_result.gap_reasons
