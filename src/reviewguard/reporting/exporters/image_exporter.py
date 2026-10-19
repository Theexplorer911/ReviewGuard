"""Visual executive summary card exporter (SVG / JPG canvas template).

Generates a high-DPI executive compliance card (1200x630) suitable for
rendering into .jpg or .png images for executive summaries and release notes.
"""

from __future__ import annotations

import html
from reviewguard.reporting.models import ComplianceReport


def export_image_card_svg(report: ComplianceReport) -> str:
    """Generate high-resolution SVG executive summary card suitable for JPG/PNG rendering."""
    status_text = "COMPLIANT"
    status_bg = "#10b981"  # green
    if report.counts.by_severity.get("CRITICAL", 0) > 0 or report.counts.by_severity.get("HIGH", 0) > 0:
        status_text = "ACTION REQUIRED"
        status_bg = "#ef4444"  # red
    elif report.counts.total > 0:
        status_text = "REVIEW RECOMMENDED"
        status_bg = "#f59e0b"  # amber

    crit_count = report.counts.by_severity.get("CRITICAL", 0)
    high_count = report.counts.by_severity.get("HIGH", 0)
    med_count = report.counts.by_severity.get("MEDIUM", 0)
    low_count = report.counts.by_severity.get("LOW", 0)

    app_name = html.escape(report.metadata.artifact_name)
    platform = html.escape(report.metadata.platform.upper())
    gen_date = html.escape(report.metadata.generated_at[:10])
    hash_short = html.escape(report.metadata.integrity_hash[:16])

    outcome = html.escape(report.summary.outcome_statement)
    if len(outcome) > 110:
        outcome = outcome[:107] + "..."

    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 630" width="1200" height="630">
    <defs>
        <linearGradient id="cardBg" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stop-color="#0f172a" />
            <stop offset="100%" stop-color="#1e293b" />
        </linearGradient>
        <linearGradient id="accentLine" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stop-color="#38bdf8" />
            <stop offset="100%" stop-color="#818cf8" />
        </linearGradient>
    </defs>

    <!-- Background -->
    <rect width="1200" height="630" rx="16" fill="url(#cardBg)" />
    <rect x="0" y="0" width="1200" height="8" fill="url(#accentLine)" />

    <!-- Brand Header -->
    <text x="60" y="70" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="28" font-weight="800" fill="#f8fafc" letter-spacing="1">REVIEWGUARD</text>
    <text x="270" y="70" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="16" font-weight="600" fill="#94a3b8">COMPLIANCE EXECUTIVE SUMMARY</text>

    <!-- Artifact Info -->
    <text x="60" y="140" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="40" font-weight="800" fill="#ffffff">{app_name}</text>
    <rect x="60" y="165" width="80" height="26" rx="4" fill="#334155" />
    <text x="100" y="183" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="13" font-weight="700" fill="#38bdf8" text-anchor="middle">{platform}</text>
    <text x="160" y="183" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="14" fill="#94a3b8">Scan Date: {gen_date} &bull; Scanner v{html.escape(report.metadata.scanner_version)}</text>

    <!-- Status Banner -->
    <rect x="60" y="220" width="1080" height="70" rx="8" fill="{status_bg}" />
    <text x="90" y="265" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="28" font-weight="900" fill="#ffffff">{status_text}</text>

    <!-- Outcome Statement -->
    <text x="60" y="335" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="20" fill="#e2e8f0">{outcome}</text>

    <!-- Metric Boxes -->
    <g transform="translate(60, 380)">
        <!-- Total -->
        <rect x="0" y="0" width="190" height="130" rx="8" fill="#1e293b" stroke="#334155" stroke-width="2" />
        <text x="95" y="65" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="44" font-weight="800" fill="#f8fafc" text-anchor="middle">{report.counts.total}</text>
        <text x="95" y="100" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="14" font-weight="700" fill="#94a3b8" text-anchor="middle">TOTAL ISSUES</text>

        <!-- Critical -->
        <rect x="220" y="0" width="190" height="130" rx="8" fill="#1e293b" stroke="#dc2626" stroke-width="2" />
        <text x="315" y="65" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="44" font-weight="800" fill="#ef4444" text-anchor="middle">{crit_count}</text>
        <text x="315" y="100" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="14" font-weight="700" fill="#ef4444" text-anchor="middle">CRITICAL</text>

        <!-- High -->
        <rect x="440" y="0" width="190" height="130" rx="8" fill="#1e293b" stroke="#ea580c" stroke-width="2" />
        <text x="535" y="65" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="44" font-weight="800" fill="#f97316" text-anchor="middle">{high_count}</text>
        <text x="535" y="100" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="14" font-weight="700" fill="#f97316" text-anchor="middle">HIGH</text>

        <!-- Medium -->
        <rect x="660" y="0" width="190" height="130" rx="8" fill="#1e293b" stroke="#d97706" stroke-width="2" />
        <text x="755" y="65" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="44" font-weight="800" fill="#fbbf24" text-anchor="middle">{med_count}</text>
        <text x="755" y="100" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="14" font-weight="700" fill="#fbbf24" text-anchor="middle">MEDIUM</text>

        <!-- Low -->
        <rect x="880" y="0" width="190" height="130" rx="8" fill="#1e293b" stroke="#2563eb" stroke-width="2" />
        <text x="975" y="65" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="44" font-weight="800" fill="#60a5fa" text-anchor="middle">{low_count}</text>
        <text x="975" y="100" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="14" font-weight="700" fill="#60a5fa" text-anchor="middle">LOW / ADVISORY</text>
    </g>

    <!-- Footer Watermark & Integrity -->
    <text x="60" y="580" font-family="ui-monospace, monospace" font-size="13" fill="#64748b">Integrity Hash: {hash_short}...</text>
    <text x="1140" y="580" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="13" fill="#64748b" text-anchor="end">ReviewGuard Air-Gapped Privacy Scanner</text>
</svg>"""
