"""Eval Harness public surface.

Usage:
    from reviewguard.evaluation import run_evaluation, load_dataset, compare_to_baseline

    cases = load_dataset("evaluation/datasets/ios_privacy_v1.yaml")
    report = run_evaluation(cases, bundle)
    print(report.metrics.f1_score)
"""

from reviewguard.evaluation.baseline import compare_to_baseline
from reviewguard.evaluation.comparators.detection import calculate_metrics
from reviewguard.evaluation.comparators.matcher import align_findings
from reviewguard.evaluation.datasets import DatasetLoadError, load_dataset, parse_evaluation_case
from reviewguard.evaluation.formatters import format_baseline_comparison, format_evaluation_report
from reviewguard.evaluation.models import (
    BaselineComparisonResult,
    DiagnosticTrace,
    EvaluationCase,
    EvaluationCaseResult,
    EvaluationMetrics,
    EvaluationReport,
    ExpectedFinding,
    FindingAlignment,
    FixtureType,
    ImprovementItem,
    RegressionItem,
    RegressionType,
)
from reviewguard.evaluation.runner import evaluate_single_case, run_evaluation

__all__ = [
    # Runner & baseline
    "run_evaluation",
    "evaluate_single_case",
    "compare_to_baseline",
    # Datasets
    "load_dataset",
    "parse_evaluation_case",
    "DatasetLoadError",
    # Formatters
    "format_evaluation_report",
    "format_baseline_comparison",
    # Comparators
    "align_findings",
    "calculate_metrics",
    # Models
    "BaselineComparisonResult",
    "DiagnosticTrace",
    "EvaluationCase",
    "EvaluationCaseResult",
    "EvaluationMetrics",
    "EvaluationReport",
    "ExpectedFinding",
    "FindingAlignment",
    "FixtureType",
    "ImprovementItem",
    "RegressionItem",
    "RegressionType",
]
