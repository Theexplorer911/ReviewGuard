"""Evaluation domain models for the Eval Harness.

All models inherit from DomainModel (frozen=True, extra="forbid").
Pure domain models representing test cases, alignments, metrics, and baseline comparisons.
"""

from __future__ import annotations

from enum import Enum
from typing import Literal

from reviewguard.domain.canonical import to_canonical_json
from reviewguard.domain.models import DomainModel, ScanResult
from reviewguard.findings.models import Finding, FindingStatus
from reviewguard.reporting.models import ReportStatus


class FixtureType(str, Enum):
    """How the evaluation case provides its input."""

    ARTIFACT = "ARTIFACT"          # Physical .ipa or .apk file
    OBSERVATIONS = "OBSERVATIONS"  # Pre-computed ScanResult


class ExpectedFinding(DomainModel):
    """Ground-truth expectation for a single finding within a case."""

    rule_id: str
    status: FindingStatus = FindingStatus.CONFIRMED
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] = "HIGH"
    expected_locators: tuple[str, ...] = ()
    expected_affected_paths: tuple[str, ...] = ()
    remediation_contains: tuple[str, ...] = ()


class EvaluationCase(DomainModel):
    """Curated ground-truth test case."""

    case_id: str
    suite: str
    platform: Literal["ios", "android"]
    fixture_type: FixtureType
    fixture_path: str | None = None
    fixture_sha256: str | None = None
    inline_scan_result: ScanResult | None = None
    expected_findings: tuple[ExpectedFinding, ...] = ()
    expected_report_status: ReportStatus = ReportStatus.COMPLETED
    expected_gap_reasons: tuple[str, ...] = ()
    description: str = ""
    provenance: str = ""


class FindingAlignment(DomainModel):
    """Two-phase alignment record between expected and actual finding."""

    expected: ExpectedFinding | None = None
    actual: Finding | None = None
    alignment_status: Literal["MATCHED", "UNEXPECTED", "MISSING"]
    severity_match: bool = True
    evidence_match: bool = True
    remediation_match: bool = True
    error_details: tuple[str, ...] = ()


class DiagnosticTrace(DomainModel):
    """Diagnostic health across intermediate pipeline stages."""

    scan_stage_ok: bool = True
    policy_stage_ok: bool = True
    findings_stage_ok: bool = True
    reporting_stage_ok: bool = True
    stage_error: str | None = None


class EvaluationCaseResult(DomainModel):
    """Outcome of evaluating a single EvaluationCase."""

    case_id: str
    passed: bool
    alignments: tuple[FindingAlignment, ...] = ()
    diagnostics: DiagnosticTrace = DiagnosticTrace()
    failure_reasons: tuple[str, ...] = ()


class EvaluationMetrics(DomainModel):
    """Statistical summary of an evaluation run across all cases."""

    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float
    f1_score: float
    severity_mismatches: int
    evidence_failures: int
    remediation_failures: int
    total_cases: int
    passed_cases: int
    failed_cases: int


class EvaluationReport(DomainModel):
    """Complete machine-readable output of an evaluation run."""

    run_id: str
    timestamp: str
    suite: str
    dataset_version: str
    scanner_version: str
    policy_bundle_version: str
    metrics: EvaluationMetrics
    case_results: tuple[EvaluationCaseResult, ...]

    def to_canonical_json(self) -> str:
        return to_canonical_json(self.model_dump())


class RegressionType(str, Enum):
    """Categories of quality regression detected between baseline and candidate."""

    NEW_FALSE_POSITIVE = "NEW_FALSE_POSITIVE"
    NEW_FALSE_NEGATIVE = "NEW_FALSE_NEGATIVE"
    SEVERITY_REGRESSION = "SEVERITY_REGRESSION"
    EVIDENCE_REGRESSION = "EVIDENCE_REGRESSION"


class RegressionItem(DomainModel):
    """Specific regression instance."""

    case_id: str
    rule_id: str
    regression_type: RegressionType
    detail: str


class ImprovementItem(DomainModel):
    """Specific improvement instance (e.g. previously failing case now passing)."""

    case_id: str
    rule_id: str
    improvement_type: str
    detail: str


class BaselineComparisonResult(DomainModel):
    """Diff and gate assessment between candidate and baseline runs."""

    passed_gate: bool
    regressions: tuple[RegressionItem, ...]
    improvements: tuple[ImprovementItem, ...]
    baseline_metrics: EvaluationMetrics
    candidate_metrics: EvaluationMetrics

    def to_canonical_json(self) -> str:
        return to_canonical_json(self.model_dump())
