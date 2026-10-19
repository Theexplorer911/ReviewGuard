"""Pydantic v2 domain models for ReviewGuard scanning engine.

All models are frozen=True, extra="forbid".
Pure domain: no I/O, no framework imports outside Pydantic.
"""

from typing import Literal
from pydantic import BaseModel, ConfigDict, Field


class DomainModel(BaseModel):
    """Base domain model configured with frozen=True and extra='forbid'."""
    model_config = ConfigDict(frozen=True, extra="forbid")


class ScanLimits(DomainModel):
    max_input_bytes: int = 4 * 2**30          # 4 GB
    max_entries: int = 100_000
    max_uncompressed_total: int = 10 * 2**30  # 10 GB
    max_ratio: int = 100                      # enforced on streamed decompression
    ratio_check_min_entry_bytes: int = 10 * 2**20
    max_entry_read_bytes: int = 50 * 2**20
    max_nested_depth: int = 2
    max_plist_depth: int = 32
    max_axml_element_depth: int = 64
    max_axml_attributes_per_element: int = 256
    max_axml_string_pool_entries: int = 1_000_000
    max_observation_value_bytes: int = 4096
    max_stdout_bytes: int = 64 * 2**20        # parent-side cap on worker output
    wall_clock_seconds: int = 900             # 15 min
    worker_memory_bytes: int = 2**30          # 1 GB


class ScanOptions(DomainModel):
    platform: Literal["ios", "android"]
    limits: ScanLimits = Field(default_factory=ScanLimits)


class Observation(DomainModel):
    id: str                                   # sha256 of canonical JSON
    kind: str
    locator: str                              # grammar in section 6
    value: str | int | bool | None
    value_truncated: bool = False
    source_path: str                          # normalized archive path
    source_offset: int | None = None
    extractor: str
    extractor_version: str


class CoverageGap(DomainModel):
    locator: str
    reason: str                               # code from gaps.py


class Diagnostic(DomainModel):
    code: str
    locator: str | None
    detail: str                               # bounded, no artifact content


class ScanResult(DomainModel):
    artifact_sha256: str
    artifact_kind: Literal["ipa", "apk"]
    scanner_version: str
    observations: tuple[Observation, ...]     # sorted by (source_path, kind, locator, id)
    coverage_gaps: tuple[CoverageGap, ...]    # sorted by (locator, reason)
    diagnostics: tuple[Diagnostic, ...]       # sorted by (code, locator)

    def to_canonical_json(self) -> str:
        from reviewguard.domain.canonical import to_canonical_json
        return to_canonical_json(self.model_dump())


class ExecutionMetadata(DomainModel):
    """Separate execution metadata preserving ScanResult byte-identity across runs."""
    isolation_level: str
    os_name: str
    duration_ms: float
    controls_verified: tuple[str, ...]
