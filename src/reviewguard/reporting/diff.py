"""Historical report diffing engine.

Compares two ComplianceReports across app versions to identify resolved issues,
new regressions, and shifts in severity or coverage.
"""

from __future__ import annotations

from reviewguard.reporting.models import (
    ComplianceReport,
    FindingDiffItem,
    FindingDiffStatus,
    ReportDiff,
)


def compare_reports(base: ComplianceReport, candidate: ComplianceReport) -> ReportDiff:
    """Compare a candidate ComplianceReport against a baseline ComplianceReport.

    Args:
        base: The historical or baseline ComplianceReport.
        candidate: The newer candidate ComplianceReport.

    Returns:
        ReportDiff detailing resolved, new, persistent, and mutated findings.
    """
    base_map = {f.rule_id: f for f in base.findings}
    cand_map = {f.rule_id: f for f in candidate.findings}

    all_rule_ids = sorted(set(base_map.keys()) | set(cand_map.keys()))

    diff_items: list[FindingDiffItem] = []
    resolved_count = 0
    new_count = 0
    persistent_count = 0
    mutated_count = 0

    for rule_id in all_rule_ids:
        in_base = rule_id in base_map
        in_cand = rule_id in cand_map

        if in_base and not in_cand:
            resolved_count += 1
            diff_items.append(
                FindingDiffItem(
                    rule_id=rule_id,
                    diff_status=FindingDiffStatus.RESOLVED,
                    base_finding=base_map[rule_id],
                    candidate_finding=None,
                    changes=("Finding resolved in candidate build.",),
                )
            )
        elif in_cand and not in_base:
            new_count += 1
            diff_items.append(
                FindingDiffItem(
                    rule_id=rule_id,
                    diff_status=FindingDiffStatus.NEW,
                    base_finding=None,
                    candidate_finding=cand_map[rule_id],
                    changes=("New compliance finding introduced.",),
                )
            )
        else:
            # Present in both
            bf = base_map[rule_id]
            cf = cand_map[rule_id]
            changes: list[str] = []

            if bf.severity != cf.severity:
                changes.append(f"Severity changed: {bf.severity} -> {cf.severity}")
            if bf.status != cf.status:
                changes.append(f"Status changed: {bf.status.value} -> {cf.status.value}")
            if len(bf.technical_evidence) != len(cf.technical_evidence):
                changes.append(f"Evidence count changed: {len(bf.technical_evidence)} -> {len(cf.technical_evidence)}")

            if changes:
                mutated_count += 1
                diff_items.append(
                    FindingDiffItem(
                        rule_id=rule_id,
                        diff_status=FindingDiffStatus.MUTATED,
                        base_finding=bf,
                        candidate_finding=cf,
                        changes=tuple(changes),
                    )
                )
            else:
                persistent_count += 1
                diff_items.append(
                    FindingDiffItem(
                        rule_id=rule_id,
                        diff_status=FindingDiffStatus.PERSISTENT,
                        base_finding=bf,
                        candidate_finding=cf,
                        changes=(),
                    )
                )

    # Coverage delta calculation
    base_gaps = len(base.coverage.coverage_gaps)
    cand_gaps = len(candidate.coverage.coverage_gaps)
    if base_gaps > cand_gaps:
        coverage_delta = f"Coverage improved: {base_gaps - cand_gaps} gap(s) resolved."
    elif cand_gaps > base_gaps:
        coverage_delta = f"Coverage degraded: {cand_gaps - base_gaps} new gap(s) encountered."
    else:
        coverage_delta = "Coverage unchanged."

    return ReportDiff(
        base_report_id=base.metadata.report_id,
        candidate_report_id=candidate.metadata.report_id,
        resolved_count=resolved_count,
        new_count=new_count,
        persistent_count=persistent_count,
        mutated_count=mutated_count,
        finding_diffs=tuple(diff_items),
        coverage_delta=coverage_delta,
    )
