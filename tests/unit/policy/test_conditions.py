"""Unit tests for policy/conditions.py — all 6 operators, negate, type errors."""

from __future__ import annotations

import pytest

from reviewguard.policy.conditions import evaluate_condition
from reviewguard.policy.errors import OperatorTypeMismatchError
from reviewguard.policy.rule import Condition
from tests.unit.policy.conftest import make_observation


# ── Helpers ────────────────────────────────────────────────────────────────────

def cond(kind: str, operator: str, value=None, negate: bool = False) -> Condition:
    return Condition(observation_kind=kind, operator=operator, value=value, negate=negate)


def obs(kind: str, value) -> object:
    return make_observation(kind=kind, value=value)


# ── equals ─────────────────────────────────────────────────────────────────────

class TestEquals:
    def test_bool_match(self):
        c = cond("manifest_present", "equals", False)
        obs_ = obs("manifest_present", False)
        matched, ids = evaluate_condition(c, (obs_,))
        assert matched is True
        assert len(ids) == 1

    def test_bool_no_match(self):
        c = cond("manifest_present", "equals", False)
        obs_ = obs("manifest_present", True)
        matched, ids = evaluate_condition(c, (obs_,))
        assert matched is False
        assert ids == []

    def test_str_match(self):
        c = cond("pkg_name", "equals", "com.example")
        obs_ = obs("pkg_name", "com.example")
        matched, _ = evaluate_condition(c, (obs_,))
        assert matched is True

    def test_int_match(self):
        c = cond("sdk_version", "equals", 30)
        obs_ = obs("sdk_version", 30)
        matched, _ = evaluate_condition(c, (obs_,))
        assert matched is True

    def test_type_mismatch_raises(self):
        # bool vs str — strict type equality
        c = cond("manifest_present", "equals", "false")
        obs_ = obs("manifest_present", False)
        with pytest.raises(OperatorTypeMismatchError):
            evaluate_condition(c, (obs_,))

    def test_no_observation(self):
        c = cond("manifest_present", "equals", False)
        matched, ids = evaluate_condition(c, ())
        assert matched is False
        assert ids == []


# ── contains ───────────────────────────────────────────────────────────────────

class TestContains:
    def test_match(self):
        c = cond("bundle_id", "contains", "example")
        obs_ = obs("bundle_id", "com.example.app")
        matched, _ = evaluate_condition(c, (obs_,))
        assert matched is True

    def test_no_match(self):
        c = cond("bundle_id", "contains", "google")
        obs_ = obs("bundle_id", "com.example.app")
        matched, _ = evaluate_condition(c, (obs_,))
        assert matched is False

    def test_obs_not_str_raises(self):
        c = cond("sdk_version", "contains", "30")
        obs_ = obs("sdk_version", 30)
        with pytest.raises(OperatorTypeMismatchError):
            evaluate_condition(c, (obs_,))


# ── exists ─────────────────────────────────────────────────────────────────────

class TestExists:
    def test_exists_with_value(self):
        c = cond("entitlement", "exists")
        obs_ = obs("entitlement", "com.apple.developer.push")
        matched, ids = evaluate_condition(c, (obs_,))
        assert matched is True

    def test_exists_none_value(self):
        c = cond("entitlement", "exists")
        obs_ = obs("entitlement", None)
        matched, ids = evaluate_condition(c, (obs_,))
        assert matched is False

    def test_exists_no_observation(self):
        c = cond("entitlement", "exists")
        matched, ids = evaluate_condition(c, ())
        assert matched is False

    def test_exists_must_have_null_value(self):
        with pytest.raises(ValueError):
            Condition(observation_kind="x", operator="exists", value="non-null")


# ── in ─────────────────────────────────────────────────────────────────────────

class TestIn:
    def test_in_match(self):
        c = cond("permission", "in", ["ACCESS_FINE_LOCATION", "CAMERA"])
        obs_ = obs("permission", "CAMERA")
        matched, _ = evaluate_condition(c, (obs_,))
        assert matched is True

    def test_in_no_match(self):
        c = cond("permission", "in", ["ACCESS_FINE_LOCATION"])
        obs_ = obs("permission", "CAMERA")
        matched, _ = evaluate_condition(c, (obs_,))
        assert matched is False

    def test_in_requires_list(self):
        with pytest.raises(ValueError):
            Condition(observation_kind="x", operator="in", value="not-a-list")


# ── greater_than ───────────────────────────────────────────────────────────────

class TestGreaterThan:
    def test_greater(self):
        c = cond("min_sdk", "greater_than", 20)
        obs_ = obs("min_sdk", 30)
        matched, _ = evaluate_condition(c, (obs_,))
        assert matched is True

    def test_not_greater(self):
        c = cond("min_sdk", "greater_than", 30)
        obs_ = obs("min_sdk", 30)
        matched, _ = evaluate_condition(c, (obs_,))
        assert matched is False

    def test_float_raises(self):
        c = cond("val", "greater_than", 5)
        obs_ = obs("val", True)  # bool is treated as int subclass — rejected
        with pytest.raises(OperatorTypeMismatchError):
            evaluate_condition(c, (obs_,))


# ── less_than ──────────────────────────────────────────────────────────────────

class TestLessThan:
    def test_less(self):
        c = cond("target_sdk", "less_than", 34)
        obs_ = obs("target_sdk", 33)
        matched, _ = evaluate_condition(c, (obs_,))
        assert matched is True

    def test_not_less(self):
        c = cond("target_sdk", "less_than", 34)
        obs_ = obs("target_sdk", 34)
        matched, _ = evaluate_condition(c, (obs_,))
        assert matched is False

    def test_bool_raises(self):
        c = cond("val", "less_than", 5)
        obs_ = obs("val", True)  # bool rejected
        with pytest.raises(OperatorTypeMismatchError):
            evaluate_condition(c, (obs_,))


# ── regex_match ────────────────────────────────────────────────────────────────

class TestRegexMatch:
    def test_match(self):
        c = cond("bundle_id", "regex_match", r"com\.[a-z]+\.app")
        obs_ = obs("bundle_id", "com.example.app")
        matched, _ = evaluate_condition(c, (obs_,))
        assert matched is True

    def test_no_match(self):
        c = cond("bundle_id", "regex_match", r"com\.[a-z]+\.app")
        obs_ = obs("bundle_id", "org.example.app")
        matched, _ = evaluate_condition(c, (obs_,))
        assert matched is False

    def test_obs_not_str_raises(self):
        c = cond("sdk_version", "regex_match", r"\d+")
        obs_ = obs("sdk_version", 30)
        with pytest.raises(OperatorTypeMismatchError):
            evaluate_condition(c, (obs_,))


# ── negate ─────────────────────────────────────────────────────────────────────

class TestNegate:
    def test_negate_true_flips_to_false(self):
        c = cond("manifest_present", "equals", True, negate=True)
        obs_ = obs("manifest_present", True)
        matched, ids = evaluate_condition(c, (obs_,))
        assert matched is False
        assert ids == []

    def test_negate_false_flips_to_true(self):
        c = cond("manifest_present", "equals", True, negate=True)
        obs_ = obs("manifest_present", False)
        matched, ids = evaluate_condition(c, (obs_,))
        assert matched is True
        # When negated and matched, returns all checked observation IDs
        assert len(ids) == 1

    def test_negate_no_observation(self):
        # No observation → base result is False → negated = True
        c = cond("missing_kind", "equals", True, negate=True)
        matched, ids = evaluate_condition(c, ())
        assert matched is True


# ── Multiple observations of same kind ────────────────────────────────────────

class TestMultipleObservations:
    def test_any_matching_obs_triggers(self):
        c = cond("permission", "equals", "CAMERA")
        obs1 = obs("permission", "INTERNET")
        obs2 = obs("permission", "CAMERA")
        matched, ids = evaluate_condition(c, (obs1, obs2))
        assert matched is True
        assert len(ids) == 1

    def test_all_non_matching(self):
        c = cond("permission", "equals", "CAMERA")
        obs1 = obs("permission", "INTERNET")
        obs2 = obs("permission", "VIBRATE")
        matched, ids = evaluate_condition(c, (obs1, obs2))
        assert matched is False
        assert ids == []
