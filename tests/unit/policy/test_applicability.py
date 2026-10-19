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
