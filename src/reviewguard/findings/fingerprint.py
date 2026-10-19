"""Deterministic finding fingerprint generation.

Computes stable, collision-resistant SHA-256 finding IDs from canonical
finding attributes. Ensures findings retain identical IDs across rescans.
"""

from __future__ import annotations

import hashlib

from reviewguard.domain.canonical import to_canonical_json
from reviewguard.findings.models import FindingStatus, TechnicalEvidence


def compute_finding_id(
    rule_id: str,
    status: FindingStatus,
    technical_evidence: tuple[TechnicalEvidence, ...],
    limitations: tuple[str, ...],
) -> str:
    """Compute a deterministic SHA-256 finding identifier.

    The fingerprint is invariant to the presentation order of observations or limitations.
    """
    payload = {
        "evidence_ids": sorted(e.observation_id for e in technical_evidence),
        "limitations": sorted(limitations),
        "locators": sorted(e.locator for e in technical_evidence),
        "rule_id": rule_id,
        "status": status.value,
    }
    canonical_str = to_canonical_json(payload)
    return hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()
