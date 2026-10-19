"""Standalone HTML and PDF-optimized exporter for ComplianceReport.

Produces self-contained, air-gapped HTML with embedded styling, responsive layout,
and print-to-PDF rules for clean document export.
"""

from __future__ import annotations

import html
from reviewguard.reporting.models import ComplianceReport


_SEVERITY_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH": "#ea580c",
    "MEDIUM": "#d97706",
    "LOW": "#2563eb",
    "INFO": "#4b5563",
}


def export_html(report: ComplianceReport) -> str:
    """Generate self-contained, print-ready HTML for the ComplianceReport."""
    sev_counts = report.counts.by_severity

    # Render finding cards
    finding_cards_html: list[str] = []
    if not report.findings:
        finding_cards_html.append(
            '<div class="card empty-card"><p>No compliance findings generated for this scan. Application passed active evaluated checks.</p></div>'
        )
    else:
        for f in report.findings:
            sev_color = _SEVERITY_COLORS.get(f.severity, "#4b5563")

            evidence_rows = ""
            if f.technical_evidence:
                evidence_rows = "".join(
                    f"<tr><td><code>{html.escape(e.source_path)}</code></td>"
                    f"<td><code>{html.escape(e.locator)}</code></td>"
                    f"<td><code>{html.escape(str(e.value))}</code></td>"
                    f"<td><span class='badge-nature'>{html.escape(e.nature.value)}</span></td></tr>"
                    for e in f.technical_evidence
                )
            else:
                evidence_rows = "<tr><td colspan='4'><em>No direct technical observations (absence check).</em></td></tr>"

            remediation_steps = "".join(
                f"<li><input type='checkbox' disabled> {html.escape(s)}</li>"
                for s in f.remediation.steps
            )

            limitations_html = ""
            if f.limitations:
                limitations_html = (
                    "<div class='finding-limitations'><strong>Limitations:</strong> "
                    + ", ".join(html.escape(lim) for lim in f.limitations)
                    + "</div>"
                )

            card = f"""
            <div class="card finding-card">
                <div class="card-header">
                    <div>
                        <span class="badge" style="background-color: {sev_color};">{html.escape(f.severity)}</span>
                        <span class="badge badge-status">{html.escape(f.status.value)}</span>
                        <span class="badge badge-cat">{html.escape(f.category)}</span>
                    </div>
                    <span class="rule-id">{html.escape(f.rule_id)}</span>
                </div>
                <h3 class="finding-title">{html.escape(f.title)}</h3>
                <p class="finding-desc">{html.escape(f.explanation)}</p>

                <div class="policy-box">
                    <strong>Policy Authority:</strong> {html.escape(f.policy_evidence.authority)} &mdash;
                    <a href="{html.escape(f.policy_evidence.url)}" target="_blank" rel="noopener">
                        {html.escape(f.policy_evidence.document)} ({html.escape(f.policy_evidence.section)})
                    </a> (v{html.escape(f.policy_evidence.rule_version)})
                </div>

                <h4>Technical Evidence</h4>
                <div class="table-container">
                    <table>
                        <thead>
                            <tr>
                                <th>Source Path</th>
                                <th>Locator</th>
                                <th>Extracted Value</th>
                                <th>Nature</th>
                            </tr>
                        </thead>
                        <tbody>{evidence_rows}</tbody>
                    </table>
                </div>

                <h4>Remediation Guidance ({html.escape(f.remediation.fix_automation)})</h4>
                <p class="remediation-summary"><strong>Summary:</strong> {html.escape(f.remediation.summary)}</p>
                <ul class="remediation-steps">{remediation_steps}</ul>
                {limitations_html}
            </div>
            """
            finding_cards_html.append(card)

    all_cards = "\n".join(finding_cards_html)

    # Coverage gaps
    gap_rows = ""
    if report.coverage.coverage_gaps:
        gap_rows = "".join(
            f"<tr><td><code>{html.escape(g.locator)}</code></td><td>{html.escape(g.reason)}</td></tr>"
            for g in report.coverage.coverage_gaps
        )
    else:
        gap_rows = "<tr><td colspan='2'><em>Full coverage achieved. Zero analysis gaps encountered.</em></td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ReviewGuard Compliance Report — {html.escape(report.metadata.artifact_name)}</title>
    <style>
        :root {{
            --bg-primary: #f8fafc;
            --bg-card: #ffffff;
            --text-main: #0f172a;
            --text-muted: #64748b;
            --border-color: #e2e8f0;
            --brand-color: #0284c7;
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background: var(--bg-primary);
            color: var(--text-main);
            line-height: 1.5;
            padding: 24px;
        }}
        .container {{ max-width: 1040px; margin: 0 auto; }}
        header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 2px solid var(--border-color);
            padding-bottom: 16px;
            margin-bottom: 24px;
        }}
        h1 {{ font-size: 24px; color: var(--text-main); }}
        .header-meta {{ font-size: 13px; color: var(--text-muted); }}
        .btn-print {{
            background: var(--brand-color);
            color: #fff;
            border: none;
            padding: 8px 16px;
            font-size: 14px;
            font-weight: 600;
            border-radius: 6px;
            cursor: pointer;
        }}
        .btn-print:hover {{ background: #0369a1; }}
        .card {{
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 8px;
            padding: 20px;
            margin-bottom: 20px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.05);
        }}
        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
            gap: 12px;
            margin-top: 12px;
        }}
        .metric-box {{
            background: #f1f5f9;
            padding: 12px;
            border-radius: 6px;
            text-align: center;
        }}
        .metric-val {{ font-size: 22px; font-weight: 700; color: #1e293b; }}
        .metric-lbl {{ font-size: 12px; color: var(--text-muted); text-transform: uppercase; }}
        .badge {{
            display: inline-block;
            color: #fff;
            padding: 3px 8px;
            font-size: 11px;
            font-weight: 700;
            border-radius: 4px;
            text-transform: uppercase;
        }}
        .badge-status {{ background: #475569; }}
        .badge-cat {{ background: #e2e8f0; color: #334155; }}
        .badge-nature {{ background: #f1f5f9; color: #475569; font-size: 11px; padding: 2px 6px; border-radius: 3px; }}
        .card-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }}
        .rule-id {{ font-family: monospace; font-size: 13px; color: var(--text-muted); }}
        .finding-title {{ font-size: 17px; margin-bottom: 6px; }}
        .finding-desc {{ font-size: 14px; color: #334155; margin-bottom: 12px; }}
        .policy-box {{
            background: #f8fafc;
            border-left: 3px solid var(--brand-color);
            padding: 8px 12px;
            font-size: 13px;
            margin-bottom: 14px;
        }}
        .policy-box a {{ color: var(--brand-color); text-decoration: none; }}
        h4 {{ font-size: 13px; text-transform: uppercase; color: var(--text-muted); margin: 12px 0 6px; }}
        .table-container {{ overflow-x: auto; margin-bottom: 10px; }}
        table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
        th, td {{ border: 1px solid var(--border-color); padding: 8px 10px; text-align: left; }}
        th {{ background: #f8fafc; font-weight: 600; color: #475569; }}
        code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 12px; }}
        .remediation-summary {{ font-size: 13px; margin-bottom: 6px; }}
        .remediation-steps {{ list-style: none; font-size: 13px; color: #334155; }}
        .remediation-steps li {{ margin-bottom: 4px; }}
        .finding-limitations {{ font-size: 12px; color: #b45309; margin-top: 8px; }}
        footer {{ font-size: 12px; color: var(--text-muted); text-align: center; margin-top: 32px; }}

        /* Print & PDF Export Rules */
        @media print {{
            body {{ background: #fff; padding: 0; }}
            .no-print {{ display: none !important; }}
            .card {{ box-shadow: none; border: 1px solid #ccc; break-inside: avoid; margin-bottom: 15px; }}
            @page {{ margin: 15mm; size: A4; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div>
                <h1>ReviewGuard Compliance Report</h1>
                <div class="header-meta">
                    Target: <strong>{html.escape(report.metadata.artifact_name)}</strong> ({html.escape(report.metadata.platform.upper())}) &bull;
                    Status: <strong>{html.escape(report.metadata.status.value)}</strong> &bull;
                    Generated: {html.escape(report.metadata.generated_at)}
                </div>
            </div>
            <button onclick="window.print()" class="no-print btn-print">Export as PDF / Print</button>
        </header>

        <section class="card">
            <h2>Executive Summary</h2>
            <p style="margin: 8px 0 12px; font-size: 15px;">{html.escape(report.summary.outcome_statement)}</p>
            <div class="summary-grid">
                <div class="metric-box"><div class="metric-val">{report.counts.total}</div><div class="metric-lbl">Total</div></div>
                <div class="metric-box"><div class="metric-val">{report.counts.confirmed}</div><div class="metric-lbl">Confirmed</div></div>
                <div class="metric-box"><div class="metric-val" style="color: {_SEVERITY_COLORS['CRITICAL']};">{sev_counts.get('CRITICAL', 0)}</div><div class="metric-lbl">Critical</div></div>
                <div class="metric-box"><div class="metric-val" style="color: {_SEVERITY_COLORS['HIGH']};">{sev_counts.get('HIGH', 0)}</div><div class="metric-lbl">High</div></div>
                <div class="metric-box"><div class="metric-val" style="color: {_SEVERITY_COLORS['MEDIUM']};">{sev_counts.get('MEDIUM', 0)}</div><div class="metric-lbl">Medium</div></div>
                <div class="metric-box"><div class="metric-val" style="color: {_SEVERITY_COLORS['LOW']};">{sev_counts.get('LOW', 0)}</div><div class="metric-lbl">Low</div></div>
            </div>
        </section>

        <section>
            <h2 style="margin-bottom: 16px;">Findings & Remediation</h2>
            {all_cards}
        </section>

        <section class="card">
            <h2>Coverage & Analysis Limitations</h2>
            <p style="margin: 6px 0 12px; font-size: 13px; color: var(--text-muted);">{html.escape(report.summary.coverage_statement)}</p>
            <table>
                <thead>
                    <tr><th>Target Locator</th><th>Limitation Reason</th></tr>
                </thead>
                <tbody>{gap_rows}</tbody>
            </table>
        </section>

        <footer>
            Integrity Hash: <code>{html.escape(report.metadata.integrity_hash)}</code> &bull;
            Scanner v{html.escape(report.metadata.scanner_version)} &bull;
            Policy Bundle v{html.escape(report.metadata.policy_bundle_version)}
        </footer>
    </div>
</body>
</html>
"""
