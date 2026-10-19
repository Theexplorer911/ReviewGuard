"""GitHub-Flavored Markdown exporter for ComplianceReport.

Generates structured Markdown suitable for CI PR comments, issue trackers,
and developer compliance audits.
"""

from __future__ import annotations

from reviewguard.reporting.models import ComplianceReport


def export_markdown(report: ComplianceReport) -> str:
    """Export ComplianceReport as formatted GitHub-Flavored Markdown."""
    lines: list[str] = [
        f"# ReviewGuard Compliance Report — {report.metadata.artifact_name}",
        "",
    ]

    # Executive Alert Box
    if report.counts.total == 0:
        lines.extend([
            "> [!NOTE]",
            "> **Scan Complete — Zero Compliance Issues Identified**",
            f"> {report.summary.outcome_statement}",
            "",
        ])
    elif report.counts.by_severity.get("CRITICAL", 0) > 0 or report.counts.by_severity.get("HIGH", 0) > 0:
        lines.extend([
            "> [!CAUTION]",
            "> **Compliance Action Required — High/Critical Violations Detected**",
            f"> {report.summary.outcome_statement}",
            "",
        ])
    else:
        lines.extend([
            "> [!WARNING]",
            "> **Compliance Review Recommended**",
            f"> {report.summary.outcome_statement}",
            "",
        ])

    # Metadata Table
    lines.extend([
        "## 1. Scan Metadata & Provenance",
        "",
        "| Attribute | Value |",
        "| :--- | :--- |",
        f"| **Report ID** | `{report.metadata.report_id}` |",
        f"| **Scan ID** | `{report.metadata.scan_id}` |",
        f"| **Platform** | `{report.metadata.platform.upper()}` |",
        f"| **Artifact SHA-256** | `{report.metadata.artifact_sha256}` |",
        f"| **Status** | **{report.metadata.status.value}** |",
        f"| **Scanner Version** | `v{report.metadata.scanner_version}` |",
        f"| **Policy Bundle** | `v{report.metadata.policy_bundle_version}` |",
        f"| **Generated At** | `{report.metadata.generated_at}` |",
        f"| **Integrity Hash** | `{report.metadata.integrity_hash[:16]}...` |",
        "",
    ])

    # Findings Summary Counts Table
    lines.extend([
        "## 2. Findings Summary",
        "",
        "| Metric | Total | Confirmed | Potential | Inconclusive |",
        "| :--- | :---: | :---: | :---: | :---: |",
        f"| **Findings** | **{report.counts.total}** | {report.counts.confirmed} | {report.counts.potential} | {report.counts.inconclusive} |",
        "",
        "| CRITICAL | HIGH | MEDIUM | LOW | INFO |",
        "| :---: | :---: | :---: | :---: | :---: |",
        f"| {report.counts.by_severity.get('CRITICAL', 0)} | {report.counts.by_severity.get('HIGH', 0)} | {report.counts.by_severity.get('MEDIUM', 0)} | {report.counts.by_severity.get('LOW', 0)} | {report.counts.by_severity.get('INFO', 0)} |",
        "",
    ])

    # Detailed Findings Cards
    lines.extend([
        "## 3. Detailed Findings",
        "",
    ])

    if not report.findings:
        lines.extend([
            "_No compliance findings generated for this scan._",
            "",
        ])
    else:
        for idx, finding in enumerate(report.findings, start=1):
            lines.extend([
                f"### {idx}. [{finding.severity}] {finding.rule_id} — {finding.title}",
                "",
                f"- **Status**: `{finding.status.value}` (Evidence: `{finding.evidence_status.value}`)",
                f"- **Category**: `{finding.category}`",
                f"- **Confidence**: `{finding.confidence}`",
                f"- **Diagnostic**: {finding.explanation}",
                "",
                "#### Policy Reference",
                f"> **{finding.policy_evidence.authority}** — [{finding.policy_evidence.document} ({finding.policy_evidence.section})]({finding.policy_evidence.url}) (v{finding.policy_evidence.rule_version})",
                "",
                "#### Technical Evidence",
            ])

            if finding.technical_evidence:
                lines.extend([
                    "| Location / Source Path | Locator | Extracted Value | Evidence Nature |",
                    "| :--- | :--- | :--- | :--- |",
                ])
                for ev in finding.technical_evidence:
                    val_str = f"`{ev.value}`" if ev.value is not None else "_null_"
                    lines.append(f"| `{ev.source_path}` | `{ev.locator}` | {val_str} | `{ev.nature.value}` |")
                lines.append("")
            else:
                lines.extend([
                    "_No direct technical observations (finding triggered by absence or coverage limitation)._",
                    "",
                ])

            lines.extend([
                "#### Remediation Plan",
                f"**Summary**: {finding.remediation.summary}",
                "",
                f"**Action Suitability**: `{finding.remediation.fix_automation}`",
                "",
                "**Action Steps**:",
            ])
            for step in finding.remediation.steps:
                lines.append(f"- [ ] {step}")

            if finding.remediation.documentation_url:
                lines.extend([
                    "",
                    f"[Official Documentation Guide]({finding.remediation.documentation_url})",
                ])

            if finding.limitations:
                lines.extend([
                    "",
                    "**Analysis Limitations**:",
                ])
                for lim in finding.limitations:
                    lines.append(f"- {lim}")

            lines.extend(["", "---", ""])

    # Coverage and Limitations
    lines.extend([
        "## 4. Coverage & Limitations",
        "",
        f"- **Coverage Statement**: {report.summary.coverage_statement}",
        f"- **Static Analysis Boundary**: {report.coverage.static_analysis_scope}",
        "",
    ])

    if report.coverage.coverage_gaps:
        lines.extend([
            "### Uninspected Artifact Gaps",
            "",
            "| Target Locator | Limitation Reason |",
            "| :--- | :--- |",
        ])
        for gap in report.coverage.coverage_gaps:
            lines.append(f"| `{gap.locator}` | `{gap.reason}` |")
        lines.append("")

    # Integrity Footer
    lines.extend([
        "## 5. Audit Verification",
        "",
        f"This report is cryptographically bound to its canonical payload via SHA-256 integrity hash: `{report.metadata.integrity_hash}`.",
        "",
        "_Generated offline by ReviewGuard Privacy & Compliance Analysis System._",
    ])

    return "\n".join(lines)
