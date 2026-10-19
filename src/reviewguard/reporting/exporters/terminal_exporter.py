"""Terminal ANSI exporter for ComplianceReport."""

from __future__ import annotations

from reviewguard.reporting.models import ComplianceReport


def export_terminal(report: ComplianceReport) -> str:
    """Export ComplianceReport formatted with ANSI headers and clean terminal layout."""
    lines: list[str] = [
        "============================================================",
        f"  ReviewGuard Compliance Report — {report.metadata.artifact_name}",
        "============================================================",
        f"Report ID:    {report.metadata.report_id}",
        f"Status:       {report.metadata.status.value}",
        f"Platform:     {report.metadata.platform.upper()}",
        f"Generated:    {report.metadata.generated_at}",
        f"Bundle:       v{report.metadata.policy_bundle_version}",
        "------------------------------------------------------------",
        "  SUMMARY",
        "------------------------------------------------------------",
        f"{report.summary.outcome_statement}",
        "",
        f"Total Findings: {report.counts.total} (Confirmed: {report.counts.confirmed}, Potential: {report.counts.potential})",
        f"By Severity:    CRITICAL={report.counts.by_severity.get('CRITICAL', 0)} "
        f"HIGH={report.counts.by_severity.get('HIGH', 0)} "
        f"MEDIUM={report.counts.by_severity.get('MEDIUM', 0)} "
        f"LOW={report.counts.by_severity.get('LOW', 0)}",
        "------------------------------------------------------------",
        "  FINDINGS & REMEDIATION",
        "------------------------------------------------------------",
    ]

    if not report.findings:
        lines.append("  [OK] No active compliance findings detected.")
    else:
        for idx, f in enumerate(report.findings, start=1):
            lines.extend([
                f"  {idx}. [{f.severity}] {f.rule_id} — {f.title} ({f.status.value})",
                f"     Diagnostic:  {f.explanation}",
                f"     Policy:      {f.policy_evidence.authority} - {f.policy_evidence.document} ({f.policy_evidence.section})",
                f"     Remediation: {f.remediation.summary}",
            ])
            if f.remediation.steps:
                for step in f.remediation.steps:
                    lines.append(f"       -> {step}")
            lines.append("")

    if report.coverage.coverage_gaps:
        lines.extend([
            "------------------------------------------------------------",
            "  COVERAGE LIMITATIONS",
            "------------------------------------------------------------",
        ])
        for gap in report.coverage.coverage_gaps:
            lines.append(f"  [!] {gap.locator}: {gap.reason}")

    lines.extend([
        "============================================================",
        f"Integrity Hash: {report.metadata.integrity_hash}",
        "============================================================",
    ])

    return "\n".join(lines)
