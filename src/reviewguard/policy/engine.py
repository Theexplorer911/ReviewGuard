"""Policy Engine — evaluate(scan_result, bundle) → tuple[RuleEvaluationResult, ...]

This is the main entry point for policy evaluation.

Contract:
  - Pure function: no I/O, no side effects, no randomness.
  - Deterministic: identical inputs → identical outputs → identical canonical JSON.
  - Results are sorted by rule_id for stable ordering.
  - Type mismatches in condition evaluation are absorbed: the condition is treated
    as not-matched and a PolicyDiagnostic is recorded (future: emitted to caller).
"""

from __future__ import annotations

from reviewguard.domain.models import Observation, ScanResult
from reviewguard.policy.applicability import Applicability, evaluate_applicability
from reviewguard.policy.conditions import evaluate_condition
from reviewguard.policy.errors import OperatorTypeMismatchError, UnknownOperatorError
from reviewguard.policy.evidence import _extract_required_kinds, classify_evidence
from reviewguard.policy.rule import (
    AnyOfCondition,
    Condition,
    EvidenceStatus,
    PolicyBundle,
    Rule,
    RuleEvaluationResult,
)


# ── Internal helpers ───────────────────────────────────────────────────────────

def _evaluate_top_level_condition(
    cond: Condition | AnyOfCondition,
    observations: tuple[Observation, ...],
    rule_id: str,
) -> tuple[bool, list[str]]:
    """Evaluate one top-level condition (Condition or AnyOfCondition).

    Returns (matched, matched_ids).
    For AnyOfCondition: True if at least ONE sub-condition matches (OR semantics).
    """
    if isinstance(cond, AnyOfCondition):
        all_matched_ids: list[str] = []
        any_matched = False
        for sub_cond in cond.any_of:
            try:
                sub_matched, sub_ids = evaluate_condition(sub_cond, observations, rule_id)
            except (OperatorTypeMismatchError, UnknownOperatorError):
                continue
            if sub_matched:
                any_matched = True
                all_matched_ids.extend(sub_ids)
        return any_matched, list(dict.fromkeys(all_matched_ids))  # preserve order, dedupe

    # Plain Condition
    try:
        return evaluate_condition(cond, observations, rule_id)
    except (OperatorTypeMismatchError, UnknownOperatorError):
        return False, []


def _evaluate_rule(
    rule: Rule,
    scan_result: ScanResult,
) -> RuleEvaluationResult:
    """Evaluate a single Rule against a ScanResult.

    Step 1: Applicability check.
    Step 2: Evaluate all top-level conditions with AND semantics.
    Step 3: Classify evidence status.
    Step 4: Return RuleEvaluationResult.
    """
    # Step 1: Applicability
    applicability, app_reason = evaluate_applicability(rule, scan_result)
    if applicability == Applicability.NOT_APPLICABLE:
        return RuleEvaluationResult(
            rule_id=rule.rule_id,
            rule_version=rule.rule_version,
            triggered=False,
            evidence_status=EvidenceStatus.ABSENT,
            matched_observations=(),
            gap_reasons=(),
            skipped=True,
            skip_reason=app_reason,
            applicability=Applicability.NOT_APPLICABLE,
            applicability_reason=app_reason,
        )

    # Step 2: Evaluate conditions (AND — short-circuit on first False)
    all_matched_ids: list[str] = []
    triggered = True

    for top_cond in rule.conditions:
        matched, matched_ids = _evaluate_top_level_condition(
            top_cond, scan_result.observations, rule.rule_id
        )
        if matched:
            all_matched_ids.extend(matched_ids)
        else:
            triggered = False
            break  # short-circuit AND

    # Deduplicate matched observation IDs (stable order)
    unique_matched = list(dict.fromkeys(all_matched_ids))

    # Step 3: Evidence classification
    relevant_kinds_present = frozenset(
        obs.kind for obs in scan_result.observations
    )
    evidence_status, gap_reasons = classify_evidence(
        rule=rule,
        triggered=triggered,
        gaps=scan_result.coverage_gaps,
        relevant_obs_kinds_present=relevant_kinds_present,
    )

    # Step 4: Build result
    return RuleEvaluationResult(
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        triggered=triggered,
        evidence_status=evidence_status,
        matched_observations=tuple(unique_matched),
        gap_reasons=gap_reasons,
        skipped=False,
        skip_reason=None,
        applicability=applicability,
        applicability_reason=app_reason,
    )


# ── Public API ─────────────────────────────────────────────────────────────────

def evaluate(
    scan_result: ScanResult,
    bundle: PolicyBundle,
) -> tuple[RuleEvaluationResult, ...]:
    """Evaluate all rules in the bundle against the scan result.

    Args:
        scan_result: The output of the Scanner Engine.
        bundle: A loaded, immutable PolicyBundle.

    Returns:
        A tuple of RuleEvaluationResult, sorted by rule_id (deterministic).

    Guarantees:
        - Pure: no I/O, no mutation of arguments.
        - Deterministic: same inputs → same outputs.
        - Total: never raises; operator/type errors are absorbed per-condition.
    """
    results: list[RuleEvaluationResult] = []

    for rule in bundle.rules:
        result = _evaluate_rule(rule, scan_result)
        results.append(result)

    # Sort by rule_id for deterministic canonical JSON
    results.sort(key=lambda r: r.rule_id)
    return tuple(results)
