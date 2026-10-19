"""Findings Engine public surface.

Usage:
    from reviewguard.findings import synthesize_findings, Finding, FindingStatus

    findings_result = synthesize_findings(scan_result, bundle, eval_results)
    for finding in findings_result.findings:
        print(finding.title, finding.status, finding.severity)
"""

from reviewguard.findings.builder import build_finding
from reviewguard.findings.engine import synthesize_findings
from reviewguard.findings.errors import (
    FindingsEngineError,
    FindingSynthesisError,
    InvalidFindingDataError,
    ObservationResolutionError,
)
from reviewguard.findings.evidence import (
    classify_evidence_nature,
    observation_to_technical_evidence,
)
from reviewguard.findings.fingerprint import compute_finding_id
from reviewguard.findings.models import (
    EvidenceNature,
    Finding,
    FindingCounts,
    FindingRemediation,
    FindingsResult,
    FindingStatus,
    PolicyEvidence,
    TechnicalEvidence,
)
from reviewguard.findings.remediation import (
    determine_fix_automation,
    enrich_remediation,
)

__all__ = [
    # Engine & builder
    "synthesize_findings",
    "build_finding",
    "compute_finding_id",
    # Models
    "EvidenceNature",
    "Finding",
    "FindingCounts",
    "FindingRemediation",
    "FindingsResult",
    "FindingStatus",
    "PolicyEvidence",
    "TechnicalEvidence",
    # Helper functions
    "classify_evidence_nature",
    "observation_to_technical_evidence",
    "determine_fix_automation",
    "enrich_remediation",
    # Errors
    "FindingsEngineError",
    "FindingSynthesisError",
    "InvalidFindingDataError",
    "ObservationResolutionError",
]
