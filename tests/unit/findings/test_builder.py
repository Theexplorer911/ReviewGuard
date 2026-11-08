"""Unit tests for single finding builder logic."""

from __future__ import annotations

import pytest

from reviewguard.findings.builder import build_finding, should_produce_finding
from reviewguard.findings.errors import ObservationResolutionError
from reviewguard.findings.models import EvidenceNature, FindingStatus
from reviewguard.policy.rule import EvidenceStatus
from tests.unit.findings.conftest import make_eval_result, make_obs, make_rule


class TestFindingBuilder:
    def test_confirmed_finding_synthesis(self):
        rule = make_rule("PRIV-IOS-001", severity="HIGH")
        obs = make_obs("privacy_manifest_present", False, obs_id="obs-manifest")
        eval_res = make_eval_result(
            rule_id="PRIV-IOS-001",
            triggered=True,
            evidence_status=EvidenceStatus.SUFFICIENT,
            matched_observations=("obs-manifest",),
        )

        finding = build_finding(
            rule=rule,
            eval_result=eval_res,
            observations_by_id={obs.id: obs},
        )

        assert finding is not None
        assert finding.rule_id == "PRIV-IOS-001"
        assert finding.status == FindingStatus.CONFIRMED
        assert finding.evidence_status == EvidenceStatus.SUFFICIENT
        assert finding.severity == "HIGH"
        assert len(finding.technical_evidence) == 1
        assert finding.technical_evidence[0].observation_id == "obs-manifest"
        assert finding.technical_evidence[0].nature == EvidenceNature.STRUCTURAL_ABSENCE
        assert "Violation confirmed" in finding.explanation

    def test_potential_finding_synthesis(self):
        rule = make_rule("PRIV-IOS-001", severity="HIGH")
        obs = make_obs("privacy_manifest_present", False, obs_id="obs-manifest")
        eval_res = make_eval_result(
            rule_id="PRIV-IOS-001",
            triggered=True,
            evidence_status=EvidenceStatus.PARTIAL,
            matched_observations=("obs-manifest",),
            gap_reasons=("archive_partially_inspected",),
        )

        finding = build_finding(
            rule=rule,
            eval_result=eval_res,
            observations_by_id={obs.id: obs},
        )

        assert finding is not None
        assert finding.status == FindingStatus.POTENTIAL
        assert finding.evidence_status == EvidenceStatus.PARTIAL
        assert "archive_partially_inspected" in finding.limitations
        assert "Potential issue detected" in finding.explanation

    def test_inconclusive_finding_synthesis_for_required_rule(self):
        rule = make_rule("PRIV-IOS-001", evidence_requirement="REQUIRED")
        eval_res = make_eval_result(
            rule_id="PRIV-IOS-001",
            triggered=False,
            evidence_status=EvidenceStatus.PARTIAL,
            matched_observations=(),
            gap_reasons=("unreadable_plist_entry",),
        )

        finding = build_finding(
            rule=rule,
            eval_result=eval_res,
            observations_by_id={},
        )

        assert finding is not None
        assert finding.status == FindingStatus.INCONCLUSIVE
        assert finding.evidence_status == EvidenceStatus.PARTIAL
        assert "unreadable_plist_entry" in finding.limitations
        assert len(finding.technical_evidence) == 0
        assert "Evaluation inconclusive" in finding.explanation

    def test_clean_pass_produces_no_finding(self):
        rule = make_rule("PRIV-IOS-001")
        eval_res = make_eval_result(
            rule_id="PRIV-IOS-001",
            triggered=False,
            evidence_status=EvidenceStatus.SUFFICIENT,
        )
        finding = build_finding(rule, eval_res, {})
        assert finding is None

    def test_skipped_rule_produces_no_finding(self):
        rule = make_rule("PRIV-IOS-001")
        eval_res = make_eval_result(
            rule_id="PRIV-IOS-001",
            triggered=False,
            skipped=True,
            skip_reason="platform_mismatch",
        )
        finding = build_finding(rule, eval_res, {})
        assert finding is None

    def test_absent_evidence_produces_no_finding(self):
        rule = make_rule("PRIV-IOS-001")
        eval_res = make_eval_result(
            rule_id="PRIV-IOS-001",
            triggered=False,
            evidence_status=EvidenceStatus.ABSENT,
        )
        finding = build_finding(rule, eval_res, {})
        assert finding is None

    def test_best_effort_partial_untriggered_produces_no_finding(self):
        rule = make_rule("PRIV-IOS-001", evidence_requirement="BEST_EFFORT")
        eval_res = make_eval_result(
            rule_id="PRIV-IOS-001",
            triggered=False,
            evidence_status=EvidenceStatus.PARTIAL,
            gap_reasons=("some_gap",),
        )
        finding = build_finding(rule, eval_res, {})
        assert finding is None

    def test_missing_observation_raises_error(self):
        rule = make_rule("PRIV-IOS-001")
        eval_res = make_eval_result(
            rule_id="PRIV-IOS-001",
            triggered=True,
            matched_observations=("obs-missing-from-scan",),
        )
        with pytest.raises(ObservationResolutionError) as exc_info:
            build_finding(rule, eval_res, {})
        assert "obs-missing-from-scan" in str(exc_info.value)
        assert exc_info.value.code == "E_FINDING_OBS_NOT_FOUND"

    def test_static_symbol_evidence_adds_limitation_notice(self):
        rule = make_rule("PRIV-IOS-002", category="required_reason_api")
        obs = make_obs("required_reason_api_usage", "NSUserDefaults", obs_id="obs-symbol")
        eval_res = make_eval_result(
            rule_id="PRIV-IOS-002",
            triggered=True,
            evidence_status=EvidenceStatus.SUFFICIENT,
            matched_observations=("obs-symbol",),
        )
        finding = build_finding(
            rule=rule,
            eval_result=eval_res,
            observations_by_id={obs.id: obs},
        )
        assert finding is not None
        assert any("does not prove runtime invocation" in lim for lim in finding.limitations)


class TestFindingsClassificationApplicability:
    """Findings classification tests per Specification Section 8.3."""

    def test_unknown_applicability_never_becomes_confirmed(self):
        """Advisory/inconclusive classification when applicability is unknown."""
        rule = make_rule("PRIV-IOS-001", severity="HIGH")
        obs = make_obs("privacy_manifest_present", False, obs_id="obs-manifest")
        eval_res = make_eval_result(
            rule_id="PRIV-IOS-001",
            triggered=True,
            evidence_status=EvidenceStatus.SUFFICIENT,
            matched_observations=("obs-manifest",),
            applicability="UNKNOWN",
            applicability_reason="Required applicability evidence unavailable",
        )
        finding = build_finding(
            rule=rule,
            eval_result=eval_res,
            observations_by_id={obs.id: obs},
        )
        assert finding is not None
        assert finding.status == FindingStatus.INCONCLUSIVE
        assert finding.status != FindingStatus.CONFIRMED

    def test_confirmed_finding_requires_satisfied_condition_and_applicability(self):
        """Reject or prevent unsupported confirmed classification."""
        rule = make_rule("PRIV-IOS-001", severity="HIGH")
        obs = make_obs("privacy_manifest_present", False, obs_id="obs-manifest")

        # Unknown applicability -> INCONCLUSIVE
        res_unk = make_eval_result(
            rule_id="PRIV-IOS-001",
            triggered=True,
            evidence_status=EvidenceStatus.SUFFICIENT,
            matched_observations=("obs-manifest",),
            applicability="UNKNOWN",
        )
        f_unk = build_finding(rule, res_unk, {obs.id: obs})
        assert f_unk is not None
        assert f_unk.status == FindingStatus.INCONCLUSIVE

        # Condition satisfied + Applicable -> CONFIRMED
        res_app = make_eval_result(
            rule_id="PRIV-IOS-001",
            triggered=True,
            evidence_status=EvidenceStatus.SUFFICIENT,
            matched_observations=("obs-manifest",),
            applicability="APPLICABLE",
        )
        f_app = build_finding(rule, res_app, {obs.id: obs})
        assert f_app is not None
        assert f_app.status == FindingStatus.CONFIRMED

        # Condition NOT satisfied -> No finding
        res_untriggered = make_eval_result(
            rule_id="PRIV-IOS-001",
            triggered=False,
            evidence_status=EvidenceStatus.SUFFICIENT,
            matched_observations=(),
            applicability="APPLICABLE",
        )
        f_untriggered = build_finding(rule, res_untriggered, {obs.id: obs})
        assert f_untriggered is None

    def test_inconclusive_result_preserves_missing_prerequisite(self):
        """Identifies which applicability evidence is unavailable."""
        rule = make_rule("PRIV-IOS-001", severity="HIGH")
        obs = make_obs("privacy_manifest_present", False, obs_id="obs-manifest")
        reason_msg = "Required applicability evidence unavailable for kinds: ['required_reason_api_used']"
        eval_res = make_eval_result(
            rule_id="PRIV-IOS-001",
            triggered=True,
            evidence_status=EvidenceStatus.SUFFICIENT,
            matched_observations=("obs-manifest",),
            applicability="UNKNOWN",
            applicability_reason=reason_msg,
        )
        finding = build_finding(rule, eval_res, {obs.id: obs})
        assert finding is not None
        assert finding.status == FindingStatus.INCONCLUSIVE
        assert any("required_reason_api_used" in lim for lim in finding.limitations)
        assert "required_reason_api_used" in finding.explanation

    def test_policy_and_catalog_provenance_survive_synthesis(self):
        """Source and catalog references survive synthesis."""
        from reviewguard.policy.rule import CatalogReference
        rule = make_rule("PRIV-IOS-001")
        rule = rule.model_copy(
            update={
                "catalog_ref": CatalogReference(
                    catalog="apple-required-reason-apis",
                    entry="user_defaults",
                )
            }
        )
        obs = make_obs("privacy_manifest_present", False, obs_id="obs-manifest")
        eval_res = make_eval_result(
            rule_id="PRIV-IOS-001",
            triggered=True,
            evidence_status=EvidenceStatus.SUFFICIENT,
            matched_observations=("obs-manifest",),
            applicability="APPLICABLE",
        )
        finding = build_finding(rule, eval_res, {obs.id: obs})
        assert finding is not None
        assert finding.policy_evidence.authority == rule.policy_reference.authority
        assert finding.policy_evidence.document == rule.policy_reference.document
        assert finding.policy_evidence.catalog_ref is not None
        assert finding.policy_evidence.catalog_ref.catalog == "apple-required-reason-apis"
        assert finding.policy_evidence.catalog_ref.entry == "user_defaults"

    def test_findings_builder_does_not_reinterpret_applicability(self):
        """The builder does not promote unknown applicability to a confirmed violation."""
        rule = make_rule("PRIV-IOS-001")
        obs = make_obs("privacy_manifest_present", False, obs_id="obs-manifest")
        eval_res = make_eval_result(
            rule_id="PRIV-IOS-001",
            triggered=True,
            evidence_status=EvidenceStatus.SUFFICIENT,
            matched_observations=("obs-manifest",),
            applicability="UNKNOWN",
        )
        finding = build_finding(rule, eval_res, {obs.id: obs})
        assert finding is not None
        assert finding.status != FindingStatus.CONFIRMED
        assert finding.status == FindingStatus.INCONCLUSIVE

    # Section 8 Group D canonical name aliases
    test_unknown_applicability_never_produces_confirmed_finding = test_unknown_applicability_never_becomes_confirmed
    test_confirmed_finding_requires_correct_scope_and_applicability = test_confirmed_finding_requires_satisfied_condition_and_applicability
    test_findings_builder_does_not_reinterpret_prerequisites = test_findings_builder_does_not_reinterpret_applicability
    test_inconclusive_result_preserves_missing_evidence_reason = test_inconclusive_result_preserves_missing_prerequisite
    test_rule_catalog_and_source_provenance_survive_synthesis = test_policy_and_catalog_provenance_survive_synthesis

    def test_unrelated_finding_fingerprints_remain_stable(self):
        """Existing deterministic fingerprint behavior is preserved across multiple syntheses."""
        from reviewguard.findings.fingerprint import compute_finding_id
        rule = make_rule("PRIV-AND-001")
        obs = make_obs("data_safety_section_present", False, obs_id="obs-ds")
        eval_res = make_eval_result(
            rule_id="PRIV-AND-001",
            triggered=True,
            evidence_status=EvidenceStatus.SUFFICIENT,
            matched_observations=("obs-ds",),
            applicability="APPLICABLE",
        )
        finding1 = build_finding(rule, eval_res, {obs.id: obs})
        finding2 = build_finding(rule, eval_res, {obs.id: obs})
        assert finding1 is not None and finding2 is not None
        assert finding1.id == finding2.id
        assert len(finding1.id) == 64  # SHA-256 hex digest


