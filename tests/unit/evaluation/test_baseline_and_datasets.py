"""Unit tests for evaluation dataset loading and baseline comparison."""

from __future__ import annotations

from pathlib import Path
import pytest

from reviewguard.evaluation.baseline import compare_to_baseline
from reviewguard.evaluation.datasets import DatasetLoadError, load_dataset
from reviewguard.evaluation.models import (
    DiagnosticTrace,
    EvaluationCaseResult,
    EvaluationMetrics,
    EvaluationReport,
    ExpectedFinding,
    FindingAlignment,
    RegressionType,
)
from tests.unit.evaluation.test_matcher_and_detection import _make_dummy_finding


class TestDatasets:
    def test_load_shipped_dataset(self):
        dataset_path = Path("evaluation/datasets/ios_privacy_v1.yaml")
        cases = load_dataset(dataset_path)

        assert len(cases) >= 4
        case_ids = {c.case_id for c in cases}
        assert "TC-IOS-PRIV-001-POS" in case_ids
        assert "TC-IOS-PRIV-001-NEG" in case_ids
        assert "TC-IOS-PRIV-002-POS" in case_ids
        assert "TC-IOS-PRIV-001-INC" in case_ids

    def test_load_missing_dataset_raises(self):
        with pytest.raises(DatasetLoadError):
            load_dataset("non_existent_dataset.yaml")


class TestBaselineComparison:
    def _create_report(self, case_results: list[EvaluationCaseResult]) -> EvaluationReport:
        metrics = EvaluationMetrics(
            true_positives=1,
            false_positives=0,
            false_negatives=0,
            precision=1.0,
            recall=1.0,
            f1_score=1.0,
            severity_mismatches=0,
            evidence_failures=0,
            remediation_failures=0,
            total_cases=len(case_results),
            passed_cases=sum(1 for c in case_results if c.passed),
            failed_cases=sum(1 for c in case_results if not c.passed),
        )
        return EvaluationReport(
            run_id="run-1",
            timestamp="2026-10-18T00:00:00Z",
            suite="test",
            dataset_version="1.0.0",
            scanner_version="0.1.0",
            policy_bundle_version="0.1.0",
            metrics=metrics,
            case_results=tuple(case_results),
        )

    def test_baseline_detects_regression_false_positive(self):
        # Baseline: case C1 passed
        base_al = FindingAlignment(
            expected=ExpectedFinding(rule_id="R1"),
            actual=_make_dummy_finding("R1"),
            alignment_status="MATCHED",
        )
        base_case = EvaluationCaseResult(case_id="C1", passed=True, alignments=(base_al,))
        baseline_rep = self._create_report([base_case])

        # Candidate: case C1 failed due to new false positive
        cand_al = FindingAlignment(actual=_make_dummy_finding("SPURIOUS"), alignment_status="UNEXPECTED")
        cand_case = EvaluationCaseResult(case_id="C1", passed=False, alignments=(cand_al,))
        cand_rep = self._create_report([cand_case])

        diff = compare_to_baseline(baseline_rep, cand_rep)

        assert diff.passed_gate is False
        assert len(diff.regressions) == 1
        assert diff.regressions[0].regression_type == RegressionType.NEW_FALSE_POSITIVE
        assert diff.regressions[0].rule_id == "SPURIOUS"

    def test_baseline_detects_improvement(self):
        # Baseline: case C1 failed
        base_case = EvaluationCaseResult(case_id="C1", passed=False, alignments=())
        baseline_rep = self._create_report([base_case])

        # Candidate: case C1 now passed
        cand_case = EvaluationCaseResult(case_id="C1", passed=True, alignments=())
        cand_rep = self._create_report([cand_case])

        diff = compare_to_baseline(baseline_rep, cand_rep)

        assert diff.passed_gate is True
        assert len(diff.regressions) == 0
        assert len(diff.improvements) == 1
        assert diff.improvements[0].improvement_type == "CASE_RESOLVED"
