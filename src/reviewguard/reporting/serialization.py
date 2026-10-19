"""Serialization and deserialization helpers for ComplianceReport."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from reviewguard.reporting.models import ComplianceReport


class ReportSerializationError(Exception):
    """Raised when deserializing or validating a ComplianceReport fails."""


def load_report(source: str | Path | dict[str, Any]) -> ComplianceReport:
    """Load and validate a ComplianceReport from a file path, JSON string, or dictionary.

    Args:
        source: Path to report file, JSON string, or parsed dictionary.

    Returns:
        Validated ComplianceReport instance.

    Raises:
        ReportSerializationError: If parsing or schema validation fails.
    """
    try:
        if isinstance(source, Path):
            data = json.loads(source.read_text(encoding="utf-8"))
        elif isinstance(source, str):
            p = Path(source)
            if p.is_file():
                data = json.loads(p.read_text(encoding="utf-8"))
            else:
                data = json.loads(source)
        elif isinstance(source, dict):
            data = source
        else:
            raise ReportSerializationError(f"Unsupported source type: {type(source).__name__}")

        return ComplianceReport(**data)
    except (json.JSONDecodeError, ValidationError, OSError) as exc:
        raise ReportSerializationError(f"Failed to load compliance report: {exc}") from exc


def verify_report_integrity(report: ComplianceReport) -> bool:
    """Verify that the report payload has not been modified since generation."""
    return report.verify_integrity()
