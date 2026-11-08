"""External evidence models and common primitives."""

from __future__ import annotations

from typing import Any, Literal
from reviewguard.domain.models import DomainModel
from reviewguard.evidence.provenance import EvidenceProvenance


class AppIdentity(DomainModel):
    """Identity of an application for external compliance evidence.
    
    Tied to the application package rather than a specific APK binary version code.
    """
    platform: Literal["android"] = "android"
    package_name: str
    app_title: str | None = None
    developer_name: str | None = None
    play_store_url: str | None = None
    region: str | None = None
    locale: str | None = None
    scope: Literal["application"] = "application"


class ExternalEvidenceRecord(DomainModel):
    """Generic envelope for imported external evidence records."""
    evidence_id: str
    app_identity: AppIdentity
    evidence_kind: str
    provenance: EvidenceProvenance
    completeness: Literal["COMPLETE", "PARTIAL", "NEEDS_REVIEW"]
    payload: dict[str, Any]
    source_reference: str | None = None
