"""Terminal formatters for evaluation and baseline comparison reports.

Provides formatted ASCII/Markdown tables for CLI presentation.
"""

from __future__ import annotations

from reviewguard.evaluation.models import (
    BaselineComparisonResult,
    EvaluationReport,
)


def format_evaluation_report(report: EvaluationReport) -> str:
    """Format an EvaluationReport as a readable terminal summary."""
    lines: list[str] = [
        "============================================================",
        f"  ReviewGuard Eval Report — Suite: {report.suite}",
        "============================================================",
        f"Run ID:         {report.run_id}",
        f"Timestamp:      {report.timestamp}",
        f"Dataset:        v{report.dataset_version}",
        f"Policy Bundle:  v{report.policy_bundle_version}",
        "------------------------------------------------------------",
        "  METRICS SUMMARY",
        "------------------------------------------------------------",
        f"Total Cases:     {report.metrics.total_cases} (Passed: {report.metrics.passed_cases}, Failed: {report.metrics.failed_cases})",
        f"True Positives:  {report.metrics.true_positives}",
        f"False Positives: {report.metrics.false_positives}",
        f"False Negatives: {report.metrics.false_negatives}",
        f"Precision:       {report.metrics.precision:.4f}",
        f"Recall:          {report.metrics.recall:.4f}",
        f"F1 Score:        {report.metrics.f1_score:.4f}",
        f"Severity Errors: {report.metrics.severity_mismatches}",
        f"Evidence Errors: {report.metrics.evidence_failures}",
        f"Remediation Err: {report.metrics.remediation_failures}",
        "------------------------------------------------------------",
        "  CASE BREAKDOWN",
        "------------------------------------------------------------",
    ]

    for c in report.case_results:
        status_tag = "[PASS]" if c.passed else "[FAIL]"
        lines.append(f"{status_tag} {c.case_id}")
        for failure in c.failure_reasons:
            lines.append(f"       -> {failure}")

    lines.append("============================================================")
    return "\n".join(lines)


def format_baseline_comparison(diff: BaselineComparisonResult) -> str:
    """Format a BaselineComparisonResult as a readable terminal summary."""
    gate_tag = "[PASSED RELEASE GATE]" if diff.passed_gate else "[FAILED RELEASE GATE]"
    lines: list[str] = [
        "============================================================",
        f"  ReviewGuard Baseline Comparison — {gate_tag}",
        "============================================================",
        f"Regressions:    {len(diff.regressions)}",
        f"Improvements:   {len(diff.improvements)}",
        f"Precision:      {diff.baseline_metrics.precision:.4f} -> {diff.candidate_metrics.precision:.4f}",
        f"Recall:         {diff.baseline_metrics.recall:.4f} -> {diff.candidate_metrics.recall:.4f}",
        f"F1 Score:       {diff.baseline_metrics.f1_score:.4f} -> {diff.candidate_metrics.f1_score:.4f}",
        "------------------------------------------------------------",
    ]

    if diff.regressions:
        lines.append("  REGRESSIONS:")
        for reg in diff.regressions:
            lines.append(f"  [!] {reg.case_id} ({reg.rule_id}) [{reg.regression_type.value}]: {reg.detail}")

    if diff.improvements:
        lines.append("  IMPROVEMENTS:")
        for imp in diff.improvements:
            lines.append(f"  [+] {imp.case_id} ({imp.rule_id}): {imp.detail}")

    lines.append("============================================================")
    return "\n".join(lines)
