"""Compliance Report domain models.

All models inherit from DomainModel (frozen=True, extra="forbid").
Pure domain models representing the canonical customer-facing report, diffs, and export formats.
"""

from __future__ import annotations

import hashlib
from enum import Enum
from typing import Literal

from reviewguard.domain.canonical import to_canonical_json
from reviewguard.domain.models import CoverageGap, Diagnostic, DomainModel
from reviewguard.findings.models import Finding, FindingCounts


class ReportStatus(str, Enum):
    """Execution status of the compliance scan."""

    COMPLETED = "COMPLETED"
    COMPLETED_WITH_GAPS = "COMPLETED_WITH_GAPS"
    FAILED = "FAILED"


class ReportMetadata(DomainModel):
    """Metadata describing the scan execution, environment, and version provenance."""

    report_id: str
    scan_id: str
    generated_at: str                                    # ISO-8601 UTC timestamp
    report_schema_version: str = "1.0.0"
    scanner_version: str
    policy_bundle_version: str
    platform: Literal["ios", "android"]
    artifact_sha256: str
    artifact_name: str = "app"
    artifact_kind: Literal["ipa", "apk"]
    status: ReportStatus
    integrity_hash: str = ""                             # SHA-256 over canonical report payload


class ReportSummary(DomainModel):
    """Concise executive summary of scan results and findings."""

    outcome_statement: str
    total_findings: int
    confirmed_findings: int
    potential_findings: int
    inconclusive_findings: int
    has_critical_findings: bool
    coverage_statement: str


class CoverageAndLimitations(DomainModel):
    """Coverage gaps, diagnostics, and limitations acknowledged in the report."""

    coverage_gaps: tuple[CoverageGap, ...] = ()
    diagnostics: tuple[Diagnostic, ...] = ()
    unsupported_checks: tuple[str, ...] = ()
    static_analysis_scope: str = (
        "Static structural and symbol inspection only; runtime invocation not proven."
    )


def compute_report_payload_hash(report_dict: dict) -> str:
    """Compute the tamper-evident SHA-256 integrity hash of a report payload."""
    payload = {
        "artifact_sha256": report_dict.get("metadata", {}).get("artifact_sha256", ""),
        "coverage": report_dict.get("coverage", {}),
        "counts": report_dict.get("counts", {}),
        "findings": report_dict.get("findings", []),
        "policy_bundle_version": report_dict.get("metadata", {}).get("policy_bundle_version", ""),
        "summary": report_dict.get("summary", {}),
    }
    canonical_str = to_canonical_json(payload)
    return hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()


class ComplianceReport(DomainModel):
    """The canonical user-facing Compliance Report and principal evaluation target."""

    metadata: ReportMetadata
    summary: ReportSummary
    findings: tuple[Finding, ...]                        # Deterministically sorted findings
    counts: FindingCounts
    coverage: CoverageAndLimitations

    def to_canonical_json(self) -> str:
        return to_canonical_json(self.model_dump())

    def verify_integrity(self) -> bool:
        """Verify that the report payload matches the metadata integrity hash."""
        if not self.metadata.integrity_hash:
            return False
        expected = compute_report_payload_hash(self.model_dump())
        return self.metadata.integrity_hash == expected


# ── Report Diffing Models ──────────────────────────────────────────────────────

class FindingDiffStatus(str, Enum):
    """Status of a finding when comparing historical reports."""

    RESOLVED = "RESOLVED"        # Present in base report, absent in candidate (fixed)
    NEW = "NEW"                  # Absent in base report, present in candidate (regression/new issue)
    PERSISTENT = "PERSISTENT"    # Present in both reports with identical state
    MUTATED = "MUTATED"          # Present in both, but severity/evidence/status changed


class FindingDiffItem(DomainModel):
    """Diff detail for an individual rule finding across two reports."""

    rule_id: str
    diff_status: FindingDiffStatus
    base_finding: Finding | None = None
    candidate_finding: Finding | None = None
    changes: tuple[str, ...] = ()


class ReportDiff(DomainModel):
    """Comprehensive diff comparing two ComplianceReports."""

    base_report_id: str
    candidate_report_id: str
    resolved_count: int
    new_count: int
    persistent_count: int
    mutated_count: int
    finding_diffs: tuple[FindingDiffItem, ...]
    coverage_delta: str

    def to_canonical_json(self) -> str:
        return to_canonical_json(self.model_dump())
