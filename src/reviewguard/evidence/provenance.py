"""Provenance and verification models for external evidence."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from reviewguard.domain.models import DomainModel


class EvidenceSourceType(str, Enum):
    """Source that produced the evidence."""
    APK_SCANNER = "apk_scanner"
    PLAY_CONSOLE_CSV = "play_console_csv"
    PLAY_STORE_LISTING = "play_store_listing"
    DEVELOPER_ATTESTATION = "developer_attestation"


class VerificationStatus(str, Enum):
    """Trust and verification level of the external evidence."""
    USER_UPLOADED_UNVERIFIED = "user_uploaded_unverified"
    PUBLIC_SOURCE_CAPTURED = "public_source_captured"
    SELF_ATTESTED = "self_attested"
    AUTOMATED_ANALYSIS = "automated_analysis"


class EvidenceProvenance(DomainModel):
    """Cryptographic and temporal lineage of evidence."""
    source_type: EvidenceSourceType
    verification_status: VerificationStatus
    source_locator: str | None = None
    original_filename: str | None = None
    original_content_sha256: str
    content_type: str
    observed_at: datetime | None = None
    ingested_at: datetime
