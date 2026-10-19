"""Compliance Reporting package.

Usage:
    from reviewguard.reporting import (
        assemble_compliance_report,
        export_markdown,
        export_html,
        compare_reports,
    )

    report = assemble_compliance_report(scan_result, findings_result, bundle)
    md_content = export_markdown(report)
    html_content = export_html(report)
"""

from reviewguard.reporting.assembler import assemble_compliance_report
from reviewguard.reporting.diff import compare_reports
from reviewguard.reporting.exporters import (
    export_html,
    export_image_card_svg,
    export_json,
    export_markdown,
    export_terminal,
)
from reviewguard.reporting.models import (
    ComplianceReport,
    CoverageAndLimitations,
    FindingDiffItem,
    FindingDiffStatus,
    ReportDiff,
    ReportMetadata,
    ReportStatus,
    ReportSummary,
)
from reviewguard.reporting.serialization import (
    ReportSerializationError,
    load_report,
    verify_report_integrity,
)

__all__ = [
    # Assembler & Diffing
    "assemble_compliance_report",
    "compare_reports",
    # Serialization
    "load_report",
    "verify_report_integrity",
    "ReportSerializationError",
    # Exporters
    "export_html",
    "export_image_card_svg",
    "export_json",
    "export_markdown",
    "export_terminal",
    # Domain Models
    "ComplianceReport",
    "CoverageAndLimitations",
    "FindingDiffItem",
    "FindingDiffStatus",
    "ReportDiff",
    "ReportMetadata",
    "ReportStatus",
    "ReportSummary",
]
