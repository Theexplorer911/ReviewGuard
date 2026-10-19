"""Detection metrics and statistical calculations.

Computes True Positives, False Positives, False Negatives, Precision, Recall,
and F1 scores across evaluation runs.
"""

from __future__ import annotations

from typing import Sequence

from reviewguard.evaluation.models import EvaluationCaseResult, EvaluationMetrics


def calculate_metrics(case_results: Sequence[EvaluationCaseResult]) -> EvaluationMetrics:
    """Calculate aggregate detection and quality metrics across all evaluated cases."""
    tp = 0
    fp = 0
    fn = 0
    severity_mismatches = 0
    evidence_failures = 0
    remediation_failures = 0

    for case_res in case_results:
        for alignment in case_res.alignments:
            if alignment.alignment_status == "MATCHED":
                tp += 1
                if not alignment.severity_match:
                    severity_mismatches += 1
                if not alignment.evidence_match:
                    evidence_failures += 1
                if not alignment.remediation_match:
                    remediation_failures += 1
            elif alignment.alignment_status == "UNEXPECTED":
                fp += 1
            elif alignment.alignment_status == "MISSING":
                fn += 1

    total_cases = len(case_results)
    passed_cases = sum(1 for c in case_results if c.passed)
    failed_cases = total_cases - passed_cases

    if tp + fp > 0:
        precision = round(tp / (tp + fp), 4)
    else:
        precision = 1.0

    if tp + fn > 0:
        recall = round(tp / (tp + fn), 4)
    else:
        recall = 1.0

    if precision + recall > 0:
        f1_score = round(2 * (precision * recall) / (precision + recall), 4)
    elif precision == 1.0 and recall == 1.0:
        f1_score = 1.0
    else:
        f1_score = 0.0

    return EvaluationMetrics(
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        precision=precision,
        recall=recall,
        f1_score=f1_score,
        severity_mismatches=severity_mismatches,
        evidence_failures=evidence_failures,
        remediation_failures=remediation_failures,
        total_cases=total_cases,
        passed_cases=passed_cases,
        failed_cases=failed_cases,
    )
