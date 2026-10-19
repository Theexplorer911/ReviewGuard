"""Evaluation runner coordinating end-to-end and diagnostic pipeline execution.

Runs curated evaluation cases through scanning, policy evaluation, findings synthesis,
and compliance reporting, comparing the resulting ComplianceReport against ground-truth expectations.
"""

from __future__ import annotations

import datetime
import hashlib
from pathlib import Path
from typing import Sequence

from reviewguard.domain.models import ScanOptions, ScanResult
from reviewguard.evaluation.comparators.detection import calculate_metrics
from reviewguard.evaluation.comparators.matcher import align_findings
from reviewguard.evaluation.models import (
    DiagnosticTrace,
    EvaluationCase,
    EvaluationCaseResult,
    EvaluationReport,
    FixtureType,
)
from reviewguard.findings.engine import synthesize_findings
from reviewguard.policy.bundle import PolicyBundle
from reviewguard.policy.engine import evaluate
from reviewguard.reporting.assembler import assemble_compliance_report
from reviewguard.scanning import scan


def evaluate_single_case(
    case: EvaluationCase,
    bundle: PolicyBundle,
    fixtures_root: Path | None = None,
) -> EvaluationCaseResult:
    """Run an individual evaluation case and assess its compliance report against ground truth."""
    trace = DiagnosticTrace()
    failures: list[str] = []

    # Stage 1: Ingestion & Scanning
    try:
        if case.fixture_type == FixtureType.ARTIFACT:
            if not case.fixture_path:
                raise ValueError(f"Case '{case.case_id}' marked as ARTIFACT but fixture_path is None.")
            root = fixtures_root or Path.cwd()
            path = root / case.fixture_path
            options = ScanOptions(platform=case.platform)
            scan_result = scan(path, options)
        else:
            scan_result = case.inline_scan_result or ScanResult(
                artifact_sha256="0" * 64,
                artifact_kind="ipa" if case.platform == "ios" else "apk",
                scanner_version="0.1.0",
                observations=(),
                coverage_gaps=(),
                diagnostics=(),
            )
        trace = DiagnosticTrace(
            scan_stage_ok=True,
            policy_stage_ok=True,
            findings_stage_ok=True,
            reporting_stage_ok=True,
        )
    except Exception as exc:
        trace = DiagnosticTrace(scan_stage_ok=False, stage_error=f"Scan failure: {exc}")
        return EvaluationCaseResult(
            case_id=case.case_id,
            passed=False,
            alignments=(),
            diagnostics=trace,
            failure_reasons=(f"Pipeline failed at scanning stage: {exc}",),
        )

    # Stage 2: Policy Evaluation
    try:
        eval_results = evaluate(scan_result, bundle)
    except Exception as exc:
        trace = DiagnosticTrace(scan_stage_ok=True, policy_stage_ok=False, stage_error=f"Policy evaluation failure: {exc}")
        return EvaluationCaseResult(
            case_id=case.case_id,
            passed=False,
            alignments=(),
            diagnostics=trace,
            failure_reasons=(f"Pipeline failed at policy stage: {exc}",),
        )

    # Stage 3: Findings Synthesis
    try:
        findings_result = synthesize_findings(scan_result, bundle, eval_results)
    except Exception as exc:
        trace = DiagnosticTrace(scan_stage_ok=True, policy_stage_ok=True, findings_stage_ok=False, stage_error=f"Findings synthesis failure: {exc}")
        return EvaluationCaseResult(
            case_id=case.case_id,
            passed=False,
            alignments=(),
            diagnostics=trace,
            failure_reasons=(f"Pipeline failed at findings stage: {exc}",),
        )

    # Stage 4: Compliance Report Assembly
    try:
        report = assemble_compliance_report(scan_result, findings_result, bundle)
    except Exception as exc:
        trace = DiagnosticTrace(scan_stage_ok=True, policy_stage_ok=True, findings_stage_ok=True, reporting_stage_ok=False, stage_error=f"Reporting assembly failure: {exc}")
        return EvaluationCaseResult(
            case_id=case.case_id,
            passed=False,
            alignments=(),
            diagnostics=trace,
            failure_reasons=(f"Pipeline failed at reporting stage: {exc}",),
        )

    # Stage 5: Comparison against Ground Truth
    alignments = align_findings(case.expected_findings, report.findings)

    # Check overall pass criteria
    case_passed = True
    for alignment in alignments:
        if alignment.alignment_status != "MATCHED":
            case_passed = False
            failures.append(f"Alignment error: {alignment.alignment_status} finding for rule '{alignment.expected.rule_id if alignment.expected else (alignment.actual.rule_id if alignment.actual else '?')}'")
        else:
            if not alignment.severity_match:
                case_passed = False
                failures.append(f"Severity mismatch on rule '{alignment.expected.rule_id if alignment.expected else '?'}'")
            if not alignment.evidence_match:
                case_passed = False
                failures.append(f"Evidence mismatch on rule '{alignment.expected.rule_id if alignment.expected else '?'}'")
            if not alignment.remediation_match:
                case_passed = False
                failures.append(f"Remediation mismatch on rule '{alignment.expected.rule_id if alignment.expected else '?'}'")

    if report.metadata.status != case.expected_report_status:
        case_passed = False
        failures.append(f"Report status mismatch: expected {case.expected_report_status.value}, got {report.metadata.status.value}")

    return EvaluationCaseResult(
        case_id=case.case_id,
        passed=case_passed,
        alignments=alignments,
        diagnostics=trace,
        failure_reasons=tuple(failures),
    )


def run_evaluation(
    cases: Sequence[EvaluationCase],
    bundle: PolicyBundle,
    suite_name: str = "evaluation-suite",
    dataset_version: str = "1.0.0",
    fixtures_root: Path | None = None,
) -> EvaluationReport:
    """Run an entire evaluation suite and produce a canonical EvaluationReport."""
    case_results = tuple(evaluate_single_case(c, bundle, fixtures_root) for c in cases)
    metrics = calculate_metrics(case_results)

    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    run_hash = hashlib.sha256(f"{suite_name}:{timestamp}:{len(cases)}".encode("utf-8")).hexdigest()[:16]
    run_id = f"eval-{run_hash}"

    return EvaluationReport(
        run_id=run_id,
        timestamp=timestamp,
        suite=suite_name,
        dataset_version=dataset_version,
        scanner_version="0.1.0",
        policy_bundle_version=bundle.bundle_version,
        metrics=metrics,
        case_results=case_results,
    )
