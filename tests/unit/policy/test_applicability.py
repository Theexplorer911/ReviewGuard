"""Unit tests for policy/applicability.py."""

from __future__ import annotations

from reviewguard.policy.applicability import is_applicable
from reviewguard.policy.rule import (
    AnyOfCondition,
    Condition,
    PolicyReference,
    Remediation,
    Rule,
)
from tests.unit.policy.conftest import make_observation, make_scan_result


def _make_rule(platforms=("ios",), min_version=None, rule_id="TEST-001"):
    return Rule(
        rule_id=rule_id,
        rule_version="1.0.0",
        title="Test",
        platforms=tuple(platforms),
        min_platform_version=min_version,
        category="test",
        severity="HIGH",
        confidence="DEFINITIVE",
        policy_reference=PolicyReference(
            authority="Test", document="Doc", section="1", url="https://example.com"
        ),
        evidence_requirement="REQUIRED",
        conditions=(
            Condition(observation_kind="x", operator="exists"),
        ),
        remediation=Remediation(
            summary="Fix",
            steps=("Step 1.",),
            documentation_url="https://example.com",
        ),
    )


class TestPlatformGuard:
    def test_ios_rule_on_ios_artifact(self):
        rule = _make_rule(platforms=["ios"])
        result = make_scan_result(platform="ipa")
        applicable, reason = is_applicable(rule, result)
        assert applicable is True
        assert reason is None

    def test_ios_rule_on_android_artifact(self):
        rule = _make_rule(platforms=["ios"])
        result = make_scan_result(platform="apk")
        applicable, reason = is_applicable(rule, result)
        assert applicable is False
        assert reason is not None
        assert "android" in reason

    def test_android_rule_on_android_artifact(self):
        rule = _make_rule(platforms=["android"])
        result = make_scan_result(platform="apk")
        applicable, _ = is_applicable(rule, result)
        assert applicable is True

    def test_rule_targets_both_platforms(self):
        rule = _make_rule(platforms=["ios", "android"])
        result_ios = make_scan_result(platform="ipa")
        result_android = make_scan_result(platform="apk")
        assert is_applicable(rule, result_ios)[0] is True
        assert is_applicable(rule, result_android)[0] is True


class TestVersionGuard:
    def test_version_meets_minimum(self):
        rule = _make_rule(min_version="14.0")
        obs = make_observation("platform_version", "16.0")
        result = make_scan_result(observations=[obs], platform="ipa")
        applicable, _ = is_applicable(rule, result)
        assert applicable is True

    def test_version_below_minimum(self):
        rule = _make_rule(min_version="17.0")
        obs = make_observation("platform_version", "14.0")
        result = make_scan_result(observations=[obs], platform="ipa")
        applicable, reason = is_applicable(rule, result)
        assert applicable is False
        assert "17.0" in reason

    def test_version_exactly_meets_minimum(self):
        rule = _make_rule(min_version="14.0")
        obs = make_observation("platform_version", "14.0")
        result = make_scan_result(observations=[obs], platform="ipa")
        applicable, _ = is_applicable(rule, result)
        assert applicable is True

    def test_no_platform_version_obs_skips_version_check(self):
        """If no platform_version observation exists, version guard is skipped (conservative)."""
        rule = _make_rule(min_version="17.0")
        result = make_scan_result(observations=[], platform="ipa")
        applicable, _ = is_applicable(rule, result)
        assert applicable is True

    def test_unparseable_version_skips_version_check(self):
        rule = _make_rule(min_version="14.0")
        obs = make_observation("platform_version", "unknown")
        result = make_scan_result(observations=[obs], platform="ipa")
        applicable, _ = is_applicable(rule, result)
        assert applicable is True  # conservative — don't skip on parse failure


class TestGroupA_EvidenceKindMeaning:
    """Test group A: Evidence-kind meaning per Section 8."""

    def test_required_reason_api_requires_supported_usage_evidence(self):
        """Supported scoped API-use evidence establishes the applicable requirement -> APPLICABLE."""
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule = _make_rule().model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    evidence_kinds=("required_reason_api_used",),
                    target_scope="app_root",
                )
            }
        )
        obs = make_observation(
            "required_reason_api_used",
            True,
            locator="Payload/App.app/Binary#NSUserDefaults",
            source_path="Payload/App.app/Binary",
        )
        scan = make_scan_result(observations=[obs], platform="ipa")

        app, reason = evaluate_applicability(rule, scan)
        assert app == Applicability.APPLICABLE
        assert reason is None

    def test_missing_api_use_observation_remains_unknown(self):
        """No API-use observation (Mach-O symbol analysis deferred) must NOT be NOT_APPLICABLE; remains UNKNOWN."""
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule = _make_rule().model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    evidence_kinds=("required_reason_api_used",),
                    target_scope="app_root",
                )
            }
        )
        scan = make_scan_result(observations=[], platform="ipa")

        app, reason = evaluate_applicability(rule, scan)
        assert app != Applicability.NOT_APPLICABLE
        assert app == Applicability.UNKNOWN
        assert "Required applicability evidence unavailable" in (reason or "")

    def test_tracking_sdk_presence_is_not_automatically_tracking_usage(self):
        """Tracking SDK evidence in embedded scope does not prove app-root tracking usage."""
        from reviewguard.domain.models import Observation
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule = _make_rule().model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    evidence_kinds=("tracking_sdk_present",),
                    target_scope="app_root",
                )
            }
        )
        # Tracking SDK present only in embedded framework, not app root
        obs = Observation(
            id="obs-tr-embedded",
            kind="tracking_sdk_present",
            locator="Payload/App.app/Frameworks/AdSDK.framework",
            value=True,
            source_path="Payload/App.app/Frameworks/AdSDK.framework",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan = make_scan_result(observations=[obs], platform="ipa")
        app, _ = evaluate_applicability(rule, scan)
        assert app == Applicability.UNKNOWN

    def test_designated_sdk_evidence_is_tied_to_sdk_requirement(self):
        """Evidence of a designated SDK in Frameworks/ does not establish app_root manifest applicability."""
        from reviewguard.domain.models import Observation
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule_app_root = _make_rule().model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    evidence_kinds=("designated_sdk_present",),
                    target_scope="app_root",
                )
            }
        )
        obs_sdk = Observation(
            id="obs-sdk",
            kind="designated_sdk_present",
            locator="Payload/App.app/Frameworks/FirebaseAnalytics.framework",
            value=True,
            source_path="Payload/App.app/Frameworks/FirebaseAnalytics.framework",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan = make_scan_result(observations=[obs_sdk], platform="ipa")
        app, _ = evaluate_applicability(rule_app_root, scan)
        assert app == Applicability.UNKNOWN

    def test_catalog_membership_does_not_prove_technical_usage(self):
        """Valid catalog and source references alone do not prove applicability -> UNKNOWN."""
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec, CatalogReference

        rule = _make_rule().model_copy(
            update={
                "catalog_ref": CatalogReference(catalog="apple-required-reason-apis", entry="user_defaults"),
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    evidence_kinds=("required_reason_api_used",),
                    target_scope="app_root",
                ),
            }
        )
        obs = make_observation("privacy_manifest_present", False)
        scan = make_scan_result(observations=[obs], platform="ipa")

        app, _ = evaluate_applicability(rule, scan)
        assert app == Applicability.UNKNOWN

    def test_missing_sdk_identity_does_not_prove_sdk_absence(self):
        """Missing designated_sdk_present does NOT prove non-applicability; preserves UNKNOWN."""
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule = _make_rule().model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    evidence_kinds=("designated_sdk_present",),
                    target_scope="app_root",
                )
            }
        )
        scan = make_scan_result(observations=[], platform="ipa")
        app, _ = evaluate_applicability(rule, scan)
        assert app != Applicability.NOT_APPLICABLE
        assert app == Applicability.UNKNOWN


class TestGroupB_LogicalSemantics:
    """Test group B: Logical semantics per Section 8."""

    def test_any_of_uses_a_supported_applicable_prerequisite(self):
        """In alternative mode ('any_of'), any supported prerequisite satisfies applicability."""
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule = _make_rule().model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    prerequisite_logic="any_of",
                    evidence_kinds=("required_reason_api_used", "tracking_sdk_present"),
                    target_scope="app_root",
                )
            }
        )
        obs = make_observation(
            "required_reason_api_used",
            True,
            source_path="Payload/App.app/Binary",
        )
        scan = make_scan_result(observations=[obs], platform="ipa")

        app, reason = evaluate_applicability(rule, scan)
        assert app == Applicability.APPLICABLE
        assert reason is None

    def test_any_of_unknown_when_all_prerequisites_are_unknown(self):
        """In alternative mode ('any_of'), when all prerequisites are missing, result is UNKNOWN."""
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule = _make_rule().model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    prerequisite_logic="any_of",
                    evidence_kinds=("required_reason_api_used", "tracking_sdk_present"),
                    target_scope="app_root",
                )
            }
        )
        scan = make_scan_result(observations=[], platform="ipa")
        app, _ = evaluate_applicability(rule, scan)
        assert app == Applicability.UNKNOWN

    def test_any_of_when_only_tracking_sdk_present_remains_unknown_for_priv_ios_001(self):
        """For PRIV-IOS-001, presence of tracking_sdk_present alone does not establish applicability."""
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.loader import load_bundle
        bundle = load_bundle()
        priv_rule = next(r for r in bundle.rules if r.rule_id == "PRIV-IOS-001")

        obs_tracking = make_observation(
            "tracking_sdk_present",
            True,
            source_path="Payload/App.app/TrackingSDK",
        )
        scan = make_scan_result(observations=[obs_tracking], platform="ipa")
        app, reason = evaluate_applicability(priv_rule, scan)
        assert app == Applicability.UNKNOWN
        assert "Required applicability evidence unavailable" in (reason or "")

    def test_designated_sdk_present_does_not_satisfy_priv_ios_001(self):
        """Designated SDK in Frameworks/ cannot satisfy PRIV-IOS-001 because it establishes a distinct SDK obligation."""
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.loader import load_bundle
        bundle = load_bundle()
        priv_rule = next(r for r in bundle.rules if r.rule_id == "PRIV-IOS-001")

        obs_sdk = make_observation(
            "designated_sdk_present",
            True,
            source_path="Payload/App.app/Frameworks/Analytics.framework/Analytics",
        )
        scan = make_scan_result(observations=[obs_sdk], platform="ipa")
        app, _ = evaluate_applicability(priv_rule, scan)
        assert app == Applicability.UNKNOWN

    def test_any_of_rejects_unrelated_obligation_as_applicability_basis(self):
        """An observation representing an unrelated requirement does not satisfy any_of prerequisites."""
        from reviewguard.domain.models import Observation
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule = _make_rule().model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    prerequisite_logic="any_of",
                    evidence_kinds=("required_reason_api_used", "tracking_sdk_present"),
                    target_scope="app_root",
                )
            }
        )
        obs_unrelated = Observation(
            id="obs-cam",
            kind="camera_usage_declared",
            locator="Info.plist#NSCameraUsageDescription",
            value=True,
            source_path="Payload/App.app/Info.plist",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan = make_scan_result(observations=[obs_unrelated], platform="ipa")
        app, _ = evaluate_applicability(rule, scan)
        assert app == Applicability.UNKNOWN

    def test_all_of_requires_all_required_prerequisites(self):
        """In cumulative mode ('all_of'), all declared prerequisites must be satisfied."""
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule = _make_rule().model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    prerequisite_logic="all_of",
                    evidence_kinds=("required_reason_api_used", "tracking_sdk_present"),
                    target_scope="app_root",
                )
            }
        )
        obs1 = make_observation("required_reason_api_used", True, source_path="Payload/App.app/Binary")
        obs2 = make_observation("tracking_sdk_present", True, source_path="Payload/App.app/Binary")
        scan = make_scan_result(observations=[obs1, obs2], platform="ipa")
        app, reason = evaluate_applicability(rule, scan)
        assert app == Applicability.APPLICABLE
        assert reason is None

    def test_all_of_unknown_when_required_prerequisite_is_unknown(self):
        """In cumulative mode ('all_of'), if even one prerequisite is missing, result is UNKNOWN."""
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule = _make_rule().model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    prerequisite_logic="all_of",
                    evidence_kinds=("required_reason_api_used", "tracking_sdk_present"),
                    target_scope="app_root",
                )
            }
        )
        obs1 = make_observation("required_reason_api_used", True, source_path="Payload/App.app/Binary")
        scan = make_scan_result(observations=[obs1], platform="ipa")
        app, reason = evaluate_applicability(rule, scan)
        assert app == Applicability.UNKNOWN
        assert "tracking_sdk_present" in (reason or "")

    def test_false_prerequisite_prevents_all_of_applicability(self):
        """In cumulative mode, a prerequisite with value=False cannot satisfy applicability."""
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule = _make_rule().model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    prerequisite_logic="all_of",
                    evidence_kinds=("required_reason_api_used", "tracking_sdk_present"),
                    target_scope="app_root",
                )
            }
        )
        obs1 = make_observation("required_reason_api_used", True, source_path="Payload/App.app/Binary")
        obs2_false = make_observation("tracking_sdk_present", False, source_path="Payload/App.app/Binary")
        scan = make_scan_result(observations=[obs1, obs2_false], platform="ipa")
        app, _ = evaluate_applicability(rule, scan)
        assert app == Applicability.UNKNOWN

    def test_incompatible_scopes_do_not_satisfy_combined_prerequisites(self):
        """Prerequisites satisfied in incompatible scopes do not satisfy cumulative app_root requirement."""
        from reviewguard.domain.models import Observation
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule = _make_rule().model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    prerequisite_logic="all_of",
                    evidence_kinds=("required_reason_api_used", "tracking_sdk_present"),
                    target_scope="app_root",
                )
            }
        )
        obs_app = make_observation("required_reason_api_used", True, source_path="Payload/App.app/Binary")
        obs_sdk = Observation(
            id="obs-sdk-tr",
            kind="tracking_sdk_present",
            locator="Frameworks/SDK.framework",
            value=True,
            source_path="Payload/App.app/Frameworks/SDK.framework",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan = make_scan_result(observations=[obs_app, obs_sdk], platform="ipa")
        app, _ = evaluate_applicability(rule, scan)
        assert app == Applicability.UNKNOWN


class TestGroupC_ScopeAndCoverage:
    """Test group C: Scope and coverage per Section 8."""

    def test_app_root_rule_rejects_sdk_only_evidence(self):
        """An app_root rule rejects evidence located exclusively in Frameworks/."""
        from reviewguard.domain.models import Observation
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule = _make_rule().model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    evidence_kinds=("required_reason_api_used",),
                    target_scope="app_root",
                )
            }
        )
        obs_framework = Observation(
            id="obs-fw",
            kind="required_reason_api_used",
            locator="Payload/App.app/Frameworks/MySDK.framework/MySDK#NSUserDefaults",
            value=True,
            source_path="Payload/App.app/Frameworks/MySDK.framework/MySDK",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan = make_scan_result(observations=[obs_framework], platform="ipa")
        app, _ = evaluate_applicability(rule, scan)
        assert app == Applicability.UNKNOWN

    def test_sdk_rule_requires_evidence_for_target_sdk(self):
        """An SDK-specific rule requires evidence for its own target SDK scope."""
        from reviewguard.domain.models import Observation
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule_sdk = _make_rule(rule_id="PRIV-IOS-SDK-001").model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    evidence_kinds=("designated_sdk_present",),
                    target_scope="Frameworks/TargetSDK.framework",
                )
            }
        )
        # Evidence for a DIFFERENT SDK
        obs_other = Observation(
            id="obs-other",
            kind="designated_sdk_present",
            locator="Frameworks/OtherSDK.framework",
            value=True,
            source_path="Payload/App.app/Frameworks/OtherSDK.framework",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan_other = make_scan_result(observations=[obs_other], platform="ipa")
        assert evaluate_applicability(rule_sdk, scan_other)[0] == Applicability.UNKNOWN

        # Evidence for the MATCHING SDK
        obs_target = Observation(
            id="obs-target",
            kind="designated_sdk_present",
            locator="Frameworks/TargetSDK.framework",
            value=True,
            source_path="Payload/App.app/Frameworks/TargetSDK.framework",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan_target = make_scan_result(observations=[obs_target], platform="ipa")
        assert evaluate_applicability(rule_sdk, scan_target)[0] == Applicability.APPLICABLE

    def test_relevant_scope_gap_preserves_unknown(self):
        """A relevant coverage gap targeting the applicability scope preserves UNKNOWN."""
        from reviewguard.domain.models import CoverageGap
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule = _make_rule(rule_id="TEST-001").model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    evidence_kinds=("required_reason_api_used",),
                    target_scope="app_root",
                )
            }
        )
        obs = make_observation("TEST-001_applicable", False)
        gap = CoverageGap(locator="Payload/App.app/Binary", reason="archive_entry_encrypted")
        scan = make_scan_result(observations=[obs], gaps=[gap], platform="ipa")

        app, reason = evaluate_applicability(rule, scan)
        assert app == Applicability.UNKNOWN
        assert "coverage gaps" in (reason or "")

    def test_irrelevant_scope_gap_does_not_change_result(self):
        """A coverage gap outside the rule's evidence scope does not alter supported applicability."""
        from reviewguard.domain.models import CoverageGap
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule = _make_rule().model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    evidence_kinds=("required_reason_api_used",),
                    target_scope="app_root",
                )
            }
        )
        obs = make_observation(
            "required_reason_api_used",
            True,
            source_path="Payload/App.app/Binary",
            locator="Payload/App.app/Binary#UserDefaults",
        )
        gap = CoverageGap(locator="android_manifest", reason="parse_error")
        scan = make_scan_result(observations=[obs], gaps=[gap], platform="ipa")

        app, reason = evaluate_applicability(rule, scan)
        assert app == Applicability.APPLICABLE
        assert reason is None

    def test_unknown_component_scope_cannot_establish_applicability(self):
        """An observation with an unknown or empty scope cannot establish applicability for a scoped rule."""
        from reviewguard.domain.models import Observation
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule = _make_rule().model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    evidence_kinds=("required_reason_api_used",),
                    target_scope="Frameworks/Specific.framework",
                )
            }
        )
        obs_no_scope = Observation(
            id="obs-noscope",
            kind="required_reason_api_used",
            locator="",
            value=True,
            source_path="",
            extractor="test",
            extractor_version="1.0.0",
        )
        scan = make_scan_result(observations=[obs_no_scope], platform="ipa")
        app, _ = evaluate_applicability(rule, scan)
        assert app == Applicability.UNKNOWN

    def test_complete_negative_evidence_can_establish_not_applicable(self):
        """Supported complete negative evidence establishes NOT_APPLICABLE when no relevant gaps exist."""
        from reviewguard.policy.applicability import Applicability, evaluate_applicability
        from reviewguard.policy.rule import ApplicabilitySpec

        rule = _make_rule(rule_id="TEST-RULE-001").model_copy(
            update={
                "applicability": ApplicabilitySpec(
                    mode="evidence_required",
                    evidence_kinds=("required_reason_api_used",),
                    target_scope="app_root",
                )
            }
        )
        obs = make_observation("TEST-RULE-001_applicable", False)
        scan = make_scan_result(observations=[obs], platform="ipa")

        app, reason = evaluate_applicability(rule, scan)
        assert app == Applicability.NOT_APPLICABLE
        assert "establishes non-applicability" in (reason or "")


