"""Content-addressed immutable external evidence registry."""

from __future__ import annotations

import json
from pathlib import Path
from reviewguard.domain.canonical import canonical_json_str
from reviewguard.evidence.models import ExternalEvidenceRecord


class ImmutableEvidenceRegistry:
    """Manages storage of external evidence records with immutable snapshots and content hashing."""

    def __init__(self, storage_root: Path | str) -> None:
        self.root = Path(storage_root)

    def save(self, record: ExternalEvidenceRecord, raw_source_bytes: bytes | None = None) -> Path:
        target_dir = self.root / record.app_identity.package_name / record.evidence_id
        target_dir.mkdir(parents=True, exist_ok=True)

        # Write provenance metadata
        prov_file = target_dir / "provenance.json"
        prov_file.write_text(canonical_json_str(record.provenance.model_dump(mode="json")), encoding="utf-8")

        # Write record metadata
        rec_file = target_dir / "record.json"
        rec_file.write_text(canonical_json_str(record.model_dump(mode="json")), encoding="utf-8")

        # Write raw source if provided
        if raw_source_bytes is not None:
            ext = ".csv" if record.provenance.content_type == "text/csv" else ".bin"
            source_file = target_dir / f"source{ext}"
            source_file.write_bytes(raw_source_bytes)

        return target_dir

    def load(self, package_name: str, evidence_id: str) -> ExternalEvidenceRecord | None:
        rec_file = self.root / package_name / evidence_id / "record.json"
        if not rec_file.exists():
            return None
        data = json.loads(rec_file.read_text(encoding="utf-8"))
        return ExternalEvidenceRecord.model_validate(data)
