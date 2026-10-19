"""Technical evidence resolution and classification.

Maps raw Observations to TechnicalEvidence models and honestly categorizes
the nature of the evidence (OBSERVED_FACT vs STATIC_SYMBOL_REFERENCE vs STRUCTURAL_ABSENCE).
"""

from __future__ import annotations

from typing import Any

from reviewguard.domain.models import Observation
from reviewguard.findings.models import EvidenceNature, TechnicalEvidence


_SYMBOL_INDICATORS: tuple[str, ...] = (
    "symbol",
    "api_usage",
    "method",
    "function",
    "invocation",
    "call_site",
    "selector",
)


def classify_evidence_nature(kind: str, value: Any) -> EvidenceNature:
    """Classify the nature of an observation to ensure evidence honesty.

    - STRUCTURAL_ABSENCE: The observation indicates that a required structure, file,
      or declaration is missing entirely (e.g., presence flag is false).
    - STATIC_SYMBOL_REFERENCE: The observation identifies a symbol or API reference
      found via static binary inspection, which does not prove runtime invocation.
    - OBSERVED_FACT: An explicit factual property or flag parsed directly from
      an artifact file or manifest.
    """
    kind_lower = kind.lower()

    if (kind_lower.endswith("_present") or kind_lower.endswith("_exists")) and value is False:
        return EvidenceNature.STRUCTURAL_ABSENCE

    if any(indicator in kind_lower for indicator in _SYMBOL_INDICATORS):
        return EvidenceNature.STATIC_SYMBOL_REFERENCE

    return EvidenceNature.OBSERVED_FACT


def observation_to_technical_evidence(obs: Observation) -> TechnicalEvidence:
    """Convert a domain Observation into a structured TechnicalEvidence record."""
    nature = classify_evidence_nature(obs.kind, obs.value)
    return TechnicalEvidence(
        observation_id=obs.id,
        locator=obs.locator,
        source_path=obs.source_path,
        source_offset=obs.source_offset,
        kind=obs.kind,
        value=obs.value,
        value_truncated=obs.value_truncated,
        extractor=obs.extractor,
        extractor_version=obs.extractor_version,
        nature=nature,
    )
