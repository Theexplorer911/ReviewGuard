"""JSON exporter for ComplianceReport."""

from __future__ import annotations

import json
from reviewguard.reporting.models import ComplianceReport


def export_json(report: ComplianceReport, indent: int | None = 2) -> str:
    """Export ComplianceReport as formatted or canonical JSON string."""
    if indent is None:
        return report.to_canonical_json()
    return json.dumps(report.model_dump(), indent=indent)
