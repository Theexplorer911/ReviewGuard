"""Findings domain models.

All models inherit from DomainModel (frozen=True, extra="forbid").
Pure domain models with no I/O or external side-effects.
"""

from __future__ import annotations

from enum import Enum
from typing import Literal

from reviewguard.domain.canonical import to_canonical_json
from reviewguard.domain.models import DomainModel
from reviewguard.policy.rule import CatalogReference, EvidenceStatus


class FindingStatus(str, Enum):
    """Lifecycle status of a finding based on rule trigger and evidence sufficiency."""

    CONFIRMED = "CONFIRMED"        # Rule triggered AND evidence is SUFFICIENT
    POTENTIAL = "POTENTIAL"        # Rule triggered BUT evidence is PARTIAL (due to coverage gaps)
    INCONCLUSIVE = "INCONCLUSIVE"  # Rule NOT triggered, evidence REQUIRED, but evidence was PARTIAL


class EvidenceNature(str, Enum):
    """Honest characterization of what technical evidence represents."""

    OBSERVED_FACT = "OBSERVED_FACT"                      # Explicit parsed value (e.g. boolean flag in plist)
    STATIC_SYMBOL_REFERENCE = "STATIC_SYMBOL_REFERENCE"  # Static symbol match; does NOT prove runtime call
    STRUCTURAL_ABSENCE = "STRUCTURAL_ABSENCE"            # Required file or section is missing entirely


class TechnicalEvidence(DomainModel):
    """Granular technical fact extracted from the artifact supporting the finding."""

    observation_id: str
    locator: str                                         # e.g. "Info.plist#NSPrivacyAccessedAPITypes[0]@NSPrivacyAccessedAPIType"
    source_path: str                                     # e.g. "Payload/App.app/Info.plist"
    source_offset: int | None = None
    kind: str                                            # e.g. "required_reason_api_usage"
    value: str | int | bool | None                       # observed raw value
    value_truncated: bool = False
    extractor: str                                       # extractor name that produced this observation
    extractor_version: str
    nature: EvidenceNature                               # OBSERVED_FACT, STATIC_SYMBOL_REFERENCE, or STRUCTURAL_ABSENCE


class PolicyEvidence(DomainModel):
    """Authoritative legal/app-store documentation citation justifying the rule."""

    authority: str                                       # "Apple" | "Google"
    document: str                                        # "App Store Review Guidelines"
    section: str                                         # "5.1.2"
    url: str                                             # Canonical guideline URL
    rule_title: str                                      # Human-readable policy title
    rule_version: str                                    # Semver of the evaluating policy rule
    catalog_ref: CatalogReference | None = None          # Structured catalog provenance


class FindingRemediation(DomainModel):
    """Actionable remediation guidance tailored to the finding."""

    summary: str
    steps: tuple[str, ...]
    documentation_url: str
    affected_paths: tuple[str, ...]                      # Sorted unique paths extracted from technical evidence
    fix_automation: Literal["manual", "deterministic_patch_candidate", "unsupported"]


class Finding(DomainModel):
    """Structured compliance finding produced by the engine."""

    id: str                                              # Deterministic SHA-256 fingerprint
    rule_id: str                                         # e.g. "PRIV-IOS-001"
    rule_version: str
    title: str
    category: str                                        # e.g. "privacy_manifest"
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    confidence: Literal["DEFINITIVE", "PROBABLE", "INDICATIVE"]
    status: FindingStatus                                # CONFIRMED | POTENTIAL | INCONCLUSIVE
    evidence_status: EvidenceStatus                      # SUFFICIENT | PARTIAL | ABSENT
    explanation: str                                     # Deterministic human-readable diagnosis
    technical_evidence: tuple[TechnicalEvidence, ...]   # Sorted by (source_path, locator, observation_id)
    policy_evidence: PolicyEvidence
    catalog_ref: CatalogReference | None = None          # Structured catalog provenance
    remediation: FindingRemediation
    limitations: tuple[str, ...]                         # Applicable coverage gaps & analysis limitations


class FindingCounts(DomainModel):
    """Statistical summary of findings."""

    total: int
    confirmed: int
    potential: int
    inconclusive: int
    by_severity: dict[str, int]
    by_category: dict[str, int]


class FindingsResult(DomainModel):
    """Complete collection of synthesized findings for a scan."""

    artifact_sha256: str
    scanner_version: str
    bundle_version: str
    findings: tuple[Finding, ...]                        # Deterministically sorted
    counts: FindingCounts

    def to_canonical_json(self) -> str:
        return to_canonical_json(self.model_dump())
