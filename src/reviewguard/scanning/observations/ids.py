"""Deterministic observation ID generation."""

import hashlib
from typing import Optional
from reviewguard.domain.canonical import canonical_json_bytes


def generate_observation_id(
    artifact_sha256: str,
    extractor: str,
    extractor_version: str,
    kind: str,
    locator: str,
    source_path: str,
    source_offset: Optional[int] = None,
) -> str:
    """Generate deterministic SHA-256 ID over canonical JSON representation."""
    payload = {
        "artifact_sha256": artifact_sha256,
        "extractor": extractor,
        "extractor_version": extractor_version,
        "kind": kind,
        "locator": locator,
        "source_offset": source_offset,
        "source_path": source_path,
    }
    raw = canonical_json_bytes(payload)
    return hashlib.sha256(raw).hexdigest()
