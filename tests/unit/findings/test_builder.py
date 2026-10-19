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
