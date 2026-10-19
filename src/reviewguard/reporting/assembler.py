"""Compliance Report assembler.

Pure, deterministic assembly uniting ScanResult, FindingsResult, and PolicyBundle metadata
into the canonical user-facing ComplianceReport with tamper-evident integrity hashing.
"""

from __future__ import annotations

import hashlib
from typing import Literal

from reviewguard.domain.models import ScanResult
from reviewguard.findings.models import FindingsResult
from reviewguard.policy.bundle import PolicyBundle
from reviewguard.reporting.models import (
    ComplianceReport,
    CoverageAndLimitations,
    ReportMetadata,
    ReportStatus,
    ReportSummary,
    compute_report_payload_hash,
)


def assemble_compliance_report(
    scan_result: ScanResult,
    findings_result: FindingsResult,
    bundle: PolicyBundle,
    scan_id: str | None = None,
    report_id: str | None = None,
    generated_at: str | None = None,
    artifact_name: str | None = None,
) -> ComplianceReport:
    """Assemble a canonical ComplianceReport from completed scan and finding results.

    Args:
        scan_result: Output from the Scanner Engine.
        findings_result: Output from the Findings Engine.
        bundle: PolicyBundle used for rule evaluation.
        scan_id: Optional scan run ID.
        report_id: Optional report ID.
        generated_at: Optional ISO-8601 UTC timestamp.
        artifact_name: Optional original file name.

    Returns:
        Canonical, deterministic ComplianceReport instance with verified integrity hash.
    """
    has_gaps = len(scan_result.coverage_gaps) > 0
    status = ReportStatus.COMPLETED_WITH_GAPS if has_gaps else ReportStatus.COMPLETED

    platform: Literal["ios", "android"] = (
        "ios" if scan_result.artifact_kind == "ipa" else "android"
    )

    resolved_scan_id = scan_id or f"scan-{scan_result.artifact_sha256[:16]}"
    if not report_id:
        fingerprint = hashlib.sha256(
            f"{resolved_scan_id}:{bundle.bundle_version}:{findings_result.counts.total}".encode("utf-8")
        ).hexdigest()[:16]
        resolved_report_id = f"rep-{fingerprint}"
    else:
        resolved_report_id = report_id

    resolved_timestamp = generated_at or "2026-10-18T00:00:00Z"
    resolved_artifact_name = artifact_name or ("app.ipa" if platform == "ios" else "app.apk")

    # Assemble summary
    total = findings_result.counts.total
    confirmed = findings_result.counts.confirmed
    potential = findings_result.counts.potential
    inconclusive = findings_result.counts.inconclusive
    has_critical = findings_result.counts.by_severity.get("CRITICAL", 0) > 0

    if total == 0:
        outcome = (
            "Scan completed with 0 findings. "
            "Absence of findings does not guarantee universal store compliance."
        )
    else:
        outcome = (
            f"Scan completed with {total} finding(s) "
            f"({confirmed} confirmed, {potential} potential, {inconclusive} inconclusive)."
        )

    if has_gaps:
        coverage_statement = (
            f"{len(scan_result.coverage_gaps)} coverage limitation(s) noted during analysis."
        )
    else:
        coverage_statement = "Full artifact structural coverage achieved."

    summary = ReportSummary(
        outcome_statement=outcome,
        total_findings=total,
        confirmed_findings=confirmed,
        potential_findings=potential,
        inconclusive_findings=inconclusive,
        has_critical_findings=has_critical,
        coverage_statement=coverage_statement,
    )

    coverage = CoverageAndLimitations(
        coverage_gaps=scan_result.coverage_gaps,
        diagnostics=scan_result.diagnostics,
        unsupported_checks=(),
    )

    # Compute payload integrity hash
    payload_dict = {
        "metadata": {
            "artifact_sha256": scan_result.artifact_sha256,
            "policy_bundle_version": bundle.bundle_version,
        },
        "summary": summary.model_dump(),
        "findings": [f.model_dump() for f in findings_result.findings],
        "counts": findings_result.counts.model_dump(),
        "coverage": coverage.model_dump(),
    }
    integrity_hash = compute_report_payload_hash(payload_dict)

    metadata = ReportMetadata(
        report_id=resolved_report_id,
        scan_id=resolved_scan_id,
        generated_at=resolved_timestamp,
        report_schema_version="1.0.0",
        scanner_version=scan_result.scanner_version,
        policy_bundle_version=bundle.bundle_version,
        platform=platform,
        artifact_sha256=scan_result.artifact_sha256,
        artifact_name=resolved_artifact_name,
        artifact_kind=scan_result.artifact_kind,
        status=status,
        integrity_hash=integrity_hash,
    )

    return ComplianceReport(
        metadata=metadata,
        summary=summary,
        findings=findings_result.findings,
        counts=findings_result.counts,
        coverage=coverage,
    )
