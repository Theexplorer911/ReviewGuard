"""Findings Engine pipeline entry point.

Orchestrates the synthesis of findings from ScanResult, PolicyBundle, and RuleEvaluationResult records.
Ensures deterministic ordering, statistical aggregation, and complete evidence traceability.
"""

from __future__ import annotations

from collections import Counter
from typing import Sequence

from reviewguard.domain.models import ScanResult
from reviewguard.findings.builder import build_finding
from reviewguard.findings.models import (
    Finding,
    FindingCounts,
    FindingsResult,
    FindingStatus,
)
from reviewguard.policy.bundle import PolicyBundle
from reviewguard.policy.rule import RuleEvaluationResult


_SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


def _sort_key(finding: Finding) -> tuple[int, str, str, str]:
    """Sort key for findings: Severity rank -> Category -> Rule ID -> Finding ID."""
    return (
        _SEVERITY_RANK.get(finding.severity, 99),
        finding.category,
        finding.rule_id,
        finding.id,
    )


def synthesize_findings(
    scan_result: ScanResult,
    bundle: PolicyBundle,
    evaluation_results: Sequence[RuleEvaluationResult],
) -> FindingsResult:
    """Synthesize structured, evidence-backed findings from policy evaluations.

    Args:
        scan_result: Output from Scanner Engine with observations and gaps.
        bundle: PolicyBundle containing the evaluated Rules.
        evaluation_results: Sequence of evaluation results from the Policy Engine.

    Returns:
        FindingsResult containing deterministically sorted findings and summary metrics.
    """
    obs_by_id = {obs.id: obs for obs in scan_result.observations}
    rules_by_id = {rule.rule_id: rule for rule in bundle.rules}

    raw_findings: list[Finding] = []

    for eval_result in evaluation_results:
        rule = rules_by_id.get(eval_result.rule_id)
        if rule is None:
            continue

        finding = build_finding(
            rule=rule,
            eval_result=eval_result,
            observations_by_id=obs_by_id,
        )
        if finding is not None:
            raw_findings.append(finding)

    # Sort deterministically
    sorted_findings = tuple(sorted(raw_findings, key=_sort_key))

    # Calculate summary metrics
    confirmed_count = sum(1 for f in sorted_findings if f.status == FindingStatus.CONFIRMED)
    potential_count = sum(1 for f in sorted_findings if f.status == FindingStatus.POTENTIAL)
    inconclusive_count = sum(1 for f in sorted_findings if f.status == FindingStatus.INCONCLUSIVE)

    sev_counter = Counter(f.severity for f in sorted_findings)
    by_severity = {
        "CRITICAL": sev_counter.get("CRITICAL", 0),
        "HIGH": sev_counter.get("HIGH", 0),
        "MEDIUM": sev_counter.get("MEDIUM", 0),
        "LOW": sev_counter.get("LOW", 0),
        "INFO": sev_counter.get("INFO", 0),
    }

    cat_counter = Counter(f.category for f in sorted_findings)
    by_category = dict(sorted(cat_counter.items()))

    counts = FindingCounts(
        total=len(sorted_findings),
        confirmed=confirmed_count,
        potential=potential_count,
        inconclusive=inconclusive_count,
        by_severity=by_severity,
        by_category=by_category,
    )

    return FindingsResult(
        artifact_sha256=scan_result.artifact_sha256,
        scanner_version=scan_result.scanner_version,
        bundle_version=bundle.bundle_version,
        findings=sorted_findings,
        counts=counts,
    )
