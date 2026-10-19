"""Baseline comparison and regression detection engine.

Compares candidate evaluation runs against established baselines to detect quality
regressions, improvements, and enforce zero-regression release gates.
"""

from __future__ import annotations

from typing import Iterable

from reviewguard.evaluation.models import (
    BaselineComparisonResult,
    EvaluationReport,
    ImprovementItem,
    RegressionItem,
    RegressionType,
)


def compare_to_baseline(
    baseline: EvaluationReport,
    candidate: EvaluationReport,
    strict_zero_regression: bool = True,
    critical_rules: Iterable[str] | None = None,
) -> BaselineComparisonResult:
    """Compare candidate evaluation report against an established baseline report.

    Args:
        baseline: The approved baseline evaluation report.
        candidate: The candidate evaluation report under test.
        strict_zero_regression: If True, any regression fails the gate.
        critical_rules: Optional set of rule IDs where regressions strictly block release.

    Returns:
        BaselineComparisonResult containing detailed regressions, improvements, and gate status.
    """
    baseline_cases = {c.case_id: c for c in baseline.case_results}
    candidate_cases = {c.case_id: c for c in candidate.case_results}

    regressions: list[RegressionItem] = []
    improvements: list[ImprovementItem] = []

    for case_id, cand_case in candidate_cases.items():
        base_case = baseline_cases.get(case_id)
        if not base_case:
            continue

        # Case improved
        if not base_case.passed and cand_case.passed:
            improvements.append(
                ImprovementItem(
                    case_id=case_id,
                    rule_id="*",
                    improvement_type="CASE_RESOLVED",
                    detail="Case failed in baseline but now passes in candidate run.",
                )
            )
        # Case regressed
        elif base_case.passed and not cand_case.passed:
            # Pinpoint the exact regressions
            for cand_alignment in cand_case.alignments:
                if cand_alignment.alignment_status == "UNEXPECTED":
                    r_id = cand_alignment.actual.rule_id if cand_alignment.actual else "UNKNOWN"
                    regressions.append(
                        RegressionItem(
                            case_id=case_id,
                            rule_id=r_id,
                            regression_type=RegressionType.NEW_FALSE_POSITIVE,
                            detail=f"Newly introduced false positive finding for rule '{r_id}'.",
                        )
                    )
                elif cand_alignment.alignment_status == "MISSING":
                    r_id = cand_alignment.expected.rule_id if cand_alignment.expected else "UNKNOWN"
                    regressions.append(
                        RegressionItem(
                            case_id=case_id,
                            rule_id=r_id,
                            regression_type=RegressionType.NEW_FALSE_NEGATIVE,
                            detail=f"Previously detected finding for rule '{r_id}' is now missed (false negative).",
                        )
                    )
                elif cand_alignment.alignment_status == "MATCHED":
                    r_id = cand_alignment.expected.rule_id if cand_alignment.expected else "UNKNOWN"
                    if not cand_alignment.severity_match:
                        regressions.append(
                            RegressionItem(
                                case_id=case_id,
                                rule_id=r_id,
                                regression_type=RegressionType.SEVERITY_REGRESSION,
                                detail=f"Severity mismatch introduced for rule '{r_id}'.",
                            )
                        )
                    if not cand_alignment.evidence_match:
                        regressions.append(
                            RegressionItem(
                                case_id=case_id,
                                rule_id=r_id,
                                regression_type=RegressionType.EVIDENCE_REGRESSION,
                                detail=f"Technical evidence grounding broken for rule '{r_id}'.",
                            )
                        )

    # Determine gate pass/fail
    crit_set = set(critical_rules or ())
    if strict_zero_regression:
        passed_gate = len(regressions) == 0
    else:
        # Only regressions on critical rules fail the gate
        passed_gate = not any(r.rule_id in crit_set for r in regressions)

    return BaselineComparisonResult(
        passed_gate=passed_gate,
        regressions=tuple(regressions),
        improvements=tuple(improvements),
        baseline_metrics=baseline.metrics,
        candidate_metrics=candidate.metrics,
    )
