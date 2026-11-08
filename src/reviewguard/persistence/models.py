"""Persistence data models and query projections.

All models inherit from DomainModel (frozen=True, extra="forbid").
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from reviewguard.domain.models import DomainModel


class FeedbackStatus(str, Enum):
    """Status classification for local offline feedback."""

    AGREE = "AGREE"
    DISAGREE = "DISAGREE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    NEEDS_REVIEW = "NEEDS_REVIEW"


class ScanRecordSummary(DomainModel):
    """Lightweight projection of a past scan execution for listing and history."""

    scan_id: str
    artifact_sha256: str
    artifact_name: str
    artifact_kind: Literal["ipa", "apk"]
    platform: Literal["ios", "android"]
    scanned_at: str
    scanner_version: str
    duration_ms: int
    status: str


class ReportRecordSummary(DomainModel):
    """Lightweight projection of a stored Compliance Report for listing and history."""

    report_id: str
    scan_id: str
    generated_at: str
    report_schema_version: str
    scanner_version: str
    policy_bundle_version: str
    platform: Literal["ios", "android"]
    artifact_sha256: str
    artifact_name: str
    status: str
    integrity_hash: str
    total_findings: int
    confirmed_findings: int
    potential_findings: int
    inconclusive_findings: int
    has_critical_findings: bool


class HistoryFilter(DomainModel):
    """Query filters for scanning and report history searches."""

    artifact_sha256: str | None = None
    platform: Literal["ios", "android"] | None = None
    status: str | None = None
    from_date: str | None = None
    to_date: str | None = None
    limit: int = 50
    offset: int = 0


class FeedbackItem(DomainModel):
    """Local offline user annotation on a finding."""

    feedback_id: str
    report_id: str
    rule_id: str
    status: FeedbackStatus
    comment: str = ""
    created_at: str = ""

    def __init__(self, **data):
        if not data.get("created_at"):
            data["created_at"] = datetime.now(timezone.utc).isoformat()
        super().__init__(**data)

