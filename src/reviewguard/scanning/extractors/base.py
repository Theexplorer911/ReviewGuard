"""Extractor protocol and context contracts."""

from dataclasses import dataclass, field
from typing import List, Literal, Optional, Protocol, Sequence
from reviewguard.domain.models import CoverageGap, Diagnostic, Observation, ScanLimits
from reviewguard.scanning.views.base import ArchiveView


@dataclass(frozen=True)
class ExtractContext:
    artifact_sha256: str
    limits: ScanLimits
    platform: Literal["ios", "android"] = "ios"
    artifact_kind: Optional[str] = None
    archive_view: Optional[ArchiveView] = None


@dataclass
class ExtractOutput:
    observations: List[Observation] = field(default_factory=list)
    coverage_gaps: List[CoverageGap] = field(default_factory=list)
    diagnostics: List[Diagnostic] = field(default_factory=list)


class Extractor(Protocol):
    name: str
    version: str
    platforms: frozenset[Literal["ios", "android"]]

    def run(self, view: ArchiveView, ctx: ExtractContext) -> ExtractOutput:
        ...
