"""Unit tests for policy/engine.py — evaluate() full round-trips."""

from __future__ import annotations

import pytest

from reviewguard.policy.engine import evaluate
from reviewguard.policy.loader import load_bundle
from reviewguard.policy.rule import (
    AnyOfCondition,
    Condition,
    EvidenceStatus,
    PolicyBundle,
    PolicyReference,
    Remediation,
    Rule,
    RuleEvaluationResult,
)
from tests.unit.policy.conftest import (
    MINIMAL_RULE_YAML,
    make_gap,
    make_observation,
    make_scan_result,
    write_bundle,
)


# ── Helpers ────────────────────────────────────────────────────────────────────

def _make_bundle(rules: list[Rule]) -> PolicyBundle:
    return PolicyBundle(
        bundle_id="test",
        bundle_version="0.0.1",
        created_at="2026-10-18",
        rules=tuple(rules),
    )


def _make_rule(
    rule_id="R-001",
    platforms=("ios",),
    conditions: tuple | None = None,
    evidence_requirement="REQUIRED",
) -> Rule:
    if conditions is None:
        conditions = (
            Condition(observation_kind="privacy_manifest_present", operator="equals", value=False),
        )
    return Rule(
        rule_id=rule_id,
        rule_version="1.0.0",
        title="Test",
        platforms=tuple(platforms),
        min_platform_version=None,
        category="test",
        severity="HIGH",
        confidence="DEFINITIVE",
        policy_reference=PolicyReference(authority="T", document="D", section="1", url="https://x.com"),
        evidence_requirement=evidence_requirement,
        conditions=tuple(conditions),
        remediation=Remediation(summary="Fix", steps=("Do it.",), documentation_url="https://x.com"),
    )


# ── Core evaluate() tests ──────────────────────────────────────────────────────

class TestEvaluateTriggered:
    def test_rule_triggers_when_condition_matches(self):
        rule = _make_rule()
        obs = make_observation("privacy_manifest_present", False)
        scan = make_scan_result(observations=[obs], platform="ipa")
        bundle = _make_bundle([rule])
        results = evaluate(scan, bundle)
        assert len(results) == 1
        r = results[0]
        assert r.triggered is True
        assert r.rule_id == "R-001"
        assert r.skipped is False

    def test_rule_not_triggered_when_condition_fails(self):
        rule = _make_rule()
        obs = make_observation("privacy_manifest_present", True)
        scan = make_scan_result(observations=[obs], platform="ipa")
        bundle = _make_bundle([rule])
        results = evaluate(scan, bundle)
        assert results[0].triggered is False

    def test_skipped_for_wrong_platform(self):
        rule = _make_rule(platforms=["ios"])
        obs = make_observation("privacy_manifest_present", False)
        scan = make_scan_result(observations=[obs], platform="apk")
        bundle = _make_bundle([rule])
        results = evaluate(scan, bundle)
        assert results[0].skipped is True
        assert results[0].triggered is False


class TestAndSemantics:
    def test_both_conditions_must_match(self):
        rule = _make_rule(
            conditions=(
                Condition(observation_kind="api_used", operator="equals", value=True),
                Condition(observation_kind="api_declared", operator="equals", value=False),
            )
        )
        # Both match
        obs1 = make_observation("api_used", True)
        obs2 = make_observation("api_declared", False)
        scan = make_scan_result(observations=[obs1, obs2], platform="ipa")
        bundle = _make_bundle([rule])
        results = evaluate(scan, bundle)
        assert results[0].triggered is True

    def test_second_condition_fails_short_circuits(self):
        rule = _make_rule(
            conditions=(
                Condition(observation_kind="api_used", operator="equals", value=True),
                Condition(observation_kind="api_declared", operator="equals", value=False),
            )
        )
        obs1 = make_observation("api_used", True)
        obs2 = make_observation("api_declared", True)  # second condition fails
        scan = make_scan_result(observations=[obs1, obs2], platform="ipa")
        bundle = _make_bundle([rule])
        results = evaluate(scan, bundle)
        assert results[0].triggered is False


class TestAnyOfSemantics:
    def test_any_of_one_matches(self):
        rule = _make_rule(
            conditions=(
                AnyOfCondition(
                    any_of=(
                        Condition(observation_kind="perm_camera", operator="equals", value=True),
                        Condition(observation_kind="perm_mic", operator="equals", value=True),
                    )
                ),
            )
        )
        obs = make_observation("perm_mic", True)
        scan = make_scan_result(observations=[obs], platform="ipa")
        bundle = _make_bundle([rule])
        results = evaluate(scan, bundle)
        assert results[0].triggered is True

    def test_any_of_none_match(self):
        rule = _make_rule(
            conditions=(
                AnyOfCondition(
                    any_of=(
                        Condition(observation_kind="perm_camera", operator="equals", value=True),
                        Condition(observation_kind="perm_mic", operator="equals", value=True),
                    )
                ),
            )
        )
        scan = make_scan_result(observations=[], platform="ipa")
        bundle = _make_bundle([rule])
        results = evaluate(scan, bundle)
        assert results[0].triggered is False


class TestDeterminism:
    def test_same_inputs_produce_same_results(self):
        rule = _make_rule()
        obs = make_observation("privacy_manifest_present", False)
        scan = make_scan_result(observations=[obs], platform="ipa")
        bundle = _make_bundle([rule])
        r1 = evaluate(scan, bundle)
        r2 = evaluate(scan, bundle)
        assert r1 == r2

    def test_results_sorted_by_rule_id(self):
        r_b = _make_rule(rule_id="R-B")
        r_a = _make_rule(rule_id="R-A")
        scan = make_scan_result(platform="ipa")
        bundle = _make_bundle([r_b, r_a])  # intentionally unsorted
        results = evaluate(scan, bundle)
        assert results[0].rule_id == "R-A"
        assert results[1].rule_id == "R-B"

    def test_canonical_json_identical(self):
        from reviewguard.domain.canonical import canonical_json_str
        rule = _make_rule()
        obs = make_observation("privacy_manifest_present", False)
        scan = make_scan_result(observations=[obs], platform="ipa")
        bundle = _make_bundle([rule])
        r1 = evaluate(scan, bundle)
        r2 = evaluate(scan, bundle)
        # Serialize via model_dump — results must be identical
        j1 = canonical_json_str([r.model_dump() for r in r1])
        j2 = canonical_json_str([r.model_dump() for r in r2])
        assert j1 == j2


class TestEvidenceInResults:
    def test_triggered_with_gap_is_partial(self):
        rule = _make_rule()
        obs = make_observation("privacy_manifest_present", False)
        gap = make_gap(locator="privacy_manifest_entries", reason="parse_error")
        scan = make_scan_result(observations=[obs], gaps=[gap], platform="ipa")
        bundle = _make_bundle([rule])
        results = evaluate(scan, bundle)
        assert results[0].triggered is True
        assert results[0].evidence_status == EvidenceStatus.PARTIAL

    def test_no_obs_is_absent(self):
        rule = _make_rule()
        scan = make_scan_result(observations=[], platform="ipa")
        bundle = _make_bundle([rule])
        results = evaluate(scan, bundle)
        assert results[0].evidence_status == EvidenceStatus.ABSENT


class TestMatchedObservations:
    def test_matched_obs_ids_populated(self):
        rule = _make_rule()
        obs = make_observation("privacy_manifest_present", False, obs_id="id-abc")
        scan = make_scan_result(observations=[obs], platform="ipa")
        bundle = _make_bundle([rule])
        results = evaluate(scan, bundle)
        assert "id-abc" in results[0].matched_observations

    def test_no_matched_obs_when_not_triggered(self):
        rule = _make_rule()
        obs = make_observation("privacy_manifest_present", True)
        scan = make_scan_result(observations=[obs], platform="ipa")
        bundle = _make_bundle([rule])
        results = evaluate(scan, bundle)
        assert results[0].matched_observations == ()


class TestTypeErrorAbsorption:
    def test_type_mismatch_treats_condition_as_unmatched(self):
        """A type mismatch (int obs vs bool expected) should be absorbed — not crash."""
        rule = _make_rule(
            conditions=(
                Condition(observation_kind="sdk_version", operator="equals", value=True),
            )
        )
        # int value — type mismatch with bool rule_value
        obs = make_observation("sdk_version", 30)
        scan = make_scan_result(observations=[obs], platform="ipa")
        bundle = _make_bundle([rule])
        results = evaluate(scan, bundle)
        # Should not raise; should result in not triggered
        assert results[0].triggered is False


class TestLoadedBundleIntegration:
    def test_evaluate_with_real_loaded_bundle(self, tmp_path):
        policies_dir = write_bundle(tmp_path, MINIMAL_RULE_YAML)
        bundle = load_bundle(policies_dir=policies_dir)
        obs = make_observation("privacy_manifest_present", False)
        scan = make_scan_result(observations=[obs], platform="ipa")
        results = evaluate(scan, bundle)
        assert len(results) == 1
        assert results[0].triggered is True
