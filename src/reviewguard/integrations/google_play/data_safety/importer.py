"""High-level Data Safety declaration importer."""

from __future__ import annotations

import datetime
import hashlib
from pathlib import Path
from reviewguard.evidence.models import AppIdentity, ExternalEvidenceRecord
from reviewguard.evidence.provenance import (
    EvidenceProvenance,
    EvidenceSourceType,
    VerificationStatus,
)
from reviewguard.integrations.google_play.data_safety.csv_parser import PlayDataSafetyCsvParser
from reviewguard.integrations.google_play.data_safety.csv_validator import PlayDataSafetyCsvValidator
from reviewguard.integrations.google_play.data_safety.models import DataSafetyDeclaration


class PlayDataSafetyImporter:
    """Imports Google Play Console Data Safety export CSV into external evidence records."""

    def __init__(self) -> None:
        self.parser = PlayDataSafetyCsvParser()
        self.validator = PlayDataSafetyCsvValidator()

    def import_from_bytes(
        self,
        raw_bytes: bytes,
        app_identity: AppIdentity,
        original_filename: str | None = None,
        observed_at: datetime.datetime | None = None,
    ) -> ExternalEvidenceRecord:
        content_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        answers = self.parser.parse_bytes(raw_bytes)
        val_report = self.validator.validate(answers)

        declaration = DataSafetyDeclaration(
            app_identity=app_identity,
            answers=tuple(answers),
            taxonomy_version="v1",
        )

        provenance = EvidenceProvenance(
            source_type=EvidenceSourceType.PLAY_CONSOLE_CSV,
            verification_status=VerificationStatus.USER_UPLOADED_UNVERIFIED,
            source_locator=original_filename,
            original_filename=original_filename,
            original_content_sha256=content_sha256,
            content_type="text/csv",
            observed_at=observed_at,
            ingested_at=datetime.datetime.now(datetime.timezone.utc),
        )

        evidence_id = hashlib.sha256(
            f"{app_identity.package_name}:{EvidenceSourceType.PLAY_CONSOLE_CSV}:{content_sha256}".encode("utf-8")
        ).hexdigest()[:32]

        return ExternalEvidenceRecord(
            evidence_id=f"ext-ds-{evidence_id}",
            app_identity=app_identity,
            evidence_kind="google_play.data_safety.declaration",
            provenance=provenance,
            completeness="COMPLETE" if val_report.accepted and val_report.completeness == "COMPLETE" else "PARTIAL",
            payload=declaration.model_dump(),
            source_reference=original_filename,
        )

    def import_from_file(
        self,
        file_path: Path | str,
        app_identity: AppIdentity,
    ) -> ExternalEvidenceRecord:
        p = Path(file_path)
        data = p.read_bytes()
        return self.import_from_bytes(
            raw_bytes=data,
            app_identity=app_identity,
            original_filename=p.name,
        )
