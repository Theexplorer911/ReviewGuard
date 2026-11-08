"""Contract integration test for the ReviewGuard Eval Harness.

Runs the shipped evaluation dataset against the production policy bundle and verifies
100% precision, 100% recall, zero false positives, and self-baseline gate compliance.
"""

from __future__ import annotations

from pathlib import Path

from reviewguard.evaluation import (
    compare_to_baseline,
    format_baseline_comparison,
    format_evaluation_report,
    load_dataset,
    run_evaluation,
)
from reviewguard.policy.loader import load_bundle


def test_eval_harness_shipped_dataset_evaluation():
    dataset_path = Path("evaluation/datasets/ios_privacy_v1.yaml")
    cases = load_dataset(dataset_path)
    bundle = load_bundle()

    # Run evaluation
    report = run_evaluation(cases, bundle, suite_name="ios-privacy", dataset_version="1.0.0")

    # Assert 100% detection accuracy on curated ground truth
    assert report.metrics.total_cases == len(cases)
    assert report.metrics.failed_cases == 0, f"Failures: {[c.failure_reasons for c in report.case_results if not c.passed]}"
    assert report.metrics.passed_cases == len(cases)
    assert report.metrics.false_positives == 0
    assert report.metrics.false_negatives == 0
    assert report.metrics.precision == 1.0
    assert report.metrics.recall == 1.0
    assert report.metrics.f1_score == 1.0

    # Verify formatting output
    summary_text = format_evaluation_report(report)
    assert "ReviewGuard Eval Report" in summary_text
    assert "Precision:       1.0000" in summary_text

    # Self-comparison baseline must pass with 0 regressions
    baseline_diff = compare_to_baseline(report, report)
    assert baseline_diff.passed_gate is True
    assert len(baseline_diff.regressions) == 0

    diff_text = format_baseline_comparison(baseline_diff)
    assert "[PASSED RELEASE GATE]" in diff_text


def test_eval_harness_android_dataset_evaluation():
    dataset_path = Path("evaluation/datasets/android_privacy_v1.yaml")
    cases = load_dataset(dataset_path)
    bundle = load_bundle()

    # Run evaluation
    report = run_evaluation(cases, bundle, suite_name="android-privacy", dataset_version="1.0.0")

    # Assert 100% detection accuracy on curated Android ground truth
    assert report.metrics.total_cases == len(cases)
    assert report.metrics.failed_cases == 0, f"Failures: {[c.failure_reasons for c in report.case_results if not c.passed]}"
    assert report.metrics.passed_cases == len(cases)
    assert report.metrics.false_positives == 0
    assert report.metrics.false_negatives == 0
    assert report.metrics.precision == 1.0
    assert report.metrics.recall == 1.0
    assert report.metrics.f1_score == 1.0

    # Self-comparison baseline must pass with 0 regressions
    baseline_diff = compare_to_baseline(report, report)
    assert baseline_diff.passed_gate is True
    assert len(baseline_diff.regressions) == 0

