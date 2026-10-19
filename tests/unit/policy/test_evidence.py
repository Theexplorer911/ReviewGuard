"""Unit tests for policy/evidence.py — EvidenceStatus classification."""

from __future__ import annotations

import pytest

from reviewguard.policy.evidence import classify_evidence
from reviewguard.policy.rule import (
    Condition,
    EvidenceStatus,
    PolicyReference,
    Remediation,
    Rule,
)
from tests.unit.policy.conftest import make_gap, make_observation


def _make_rule(evidence_requirement="REQUIRED", kind="privacy_manifest_present"):
    return Rule(
        rule_id="TEST-001",
        rule_version="1.0.0",
        title="Test",
        platforms=("ios",),
        min_platform_version=None,
        category="test",
        severity="HIGH",
        confidence="DEFINITIVE",
        policy_reference=PolicyReference(
            authority="T", document="D", section="1", url="https://x.com"
        ),
        evidence_requirement=evidence_requirement,
        conditions=(
            Condition(observation_kind=kind, operator="exists"),
        ),
        remediation=Remediation(
            summary="Fix", steps=("Do it.",), documentation_url="https://x.com"
        ),
    )


class TestRequiredRule:
    def test_triggered_no_gaps_sufficient(self):
        rule = _make_rule("REQUIRED")
        status, reasons = classify_evidence(
            rule=rule,
            triggered=True,
            gaps=(),
            relevant_obs_kinds_present=frozenset({"privacy_manifest_present"}),
        )
        assert status == EvidenceStatus.SUFFICIENT
        assert reasons == ()

    def test_triggered_relevant_gap_partial(self):
        rule = _make_rule("REQUIRED")
        gap = make_gap(locator="privacy_manifest_entries", reason="parse_error")
        status, reasons = classify_evidence(
            rule=rule,
            triggered=True,
            gaps=(gap,),
            relevant_obs_kinds_present=frozenset({"privacy_manifest_present"}),
        )
        assert status == EvidenceStatus.PARTIAL
        assert "parse_error" in reasons

    def test_not_triggered_all_obs_present_sufficient(self):
        rule = _make_rule("REQUIRED")
        status, _ = classify_evidence(
            rule=rule,
            triggered=False,
            gaps=(),
            relevant_obs_kinds_present=frozenset({"privacy_manifest_present"}),
        )
        assert status == EvidenceStatus.SUFFICIENT

    def test_not_triggered_relevant_gap_partial(self):
        rule = _make_rule("REQUIRED")
        gap = make_gap(locator="privacy_manifest_entries", reason="encrypted_entry")
        status, reasons = classify_evidence(
            rule=rule,
            triggered=False,
            gaps=(gap,),
            relevant_obs_kinds_present=frozenset(),
        )
        assert status == EvidenceStatus.PARTIAL

    def test_no_obs_no_gaps_absent(self):
        rule = _make_rule("REQUIRED")
        status, _ = classify_evidence(
            rule=rule,
            triggered=False,
            gaps=(),
            relevant_obs_kinds_present=frozenset(),
        )
        assert status == EvidenceStatus.ABSENT

    def test_irrelevant_gap_does_not_affect_status(self):
        rule = _make_rule("REQUIRED")
        gap = make_gap(locator="dex_classes_method_count", reason="dex_parsing_deferred")
        status, _ = classify_evidence(
            rule=rule,
            triggered=False,
            gaps=(gap,),
            relevant_obs_kinds_present=frozenset({"privacy_manifest_present"}),
        )
        # Gap is not relevant to privacy_manifest — should be SUFFICIENT
        assert status == EvidenceStatus.SUFFICIENT


class TestBestEffortRule:
    def test_best_effort_always_sufficient(self):
        rule = _make_rule("BEST_EFFORT")
        gap = make_gap(locator="privacy_manifest_entries", reason="parse_error")
        status, reasons = classify_evidence(
            rule=rule,
            triggered=True,
            gaps=(gap,),
            relevant_obs_kinds_present=frozenset(),
        )
        assert status == EvidenceStatus.SUFFICIENT
        # Gap reasons still reported for informational purposes
        assert "parse_error" in reasons


class TestAdvisoryRule:
    def test_advisory_always_sufficient(self):
        rule = _make_rule("ADVISORY")
        gap = make_gap(locator="privacy_manifest_entries", reason="parse_error")
        status, _ = classify_evidence(
            rule=rule,
            triggered=False,
            gaps=(gap,),
            relevant_obs_kinds_present=frozenset(),
        )
        assert status == EvidenceStatus.SUFFICIENT
