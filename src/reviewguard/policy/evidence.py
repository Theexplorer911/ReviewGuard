"""Evidence sufficiency classification.

Determines how complete the evidence is for a given rule evaluation,
based on whether the rule was triggered and whether relevant coverage gaps exist.

Relevance rule:
  A CoverageGap is relevant to a condition when the gap's locator prefix
  matches the condition's observation_kind prefix (dot-separated first segment).

  Example:
    gap.locator   = "privacy_manifest.entitlements"
    kind          = "privacy_manifest_present"
    → prefix of gap = "privacy_manifest"
    → prefix of kind = "privacy_manifest"
    → RELEVANT

  Simple prefix rule: split on "_" and compare the first TWO tokens.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Union

from reviewguard.domain.models import CoverageGap
from reviewguard.policy.rule import AnyOfCondition, Condition, EvidenceStatus, Rule

if TYPE_CHECKING:
    pass


def _kind_prefix(s: str) -> str:
    """Return the first two underscore-delimited tokens of a string as a prefix key."""
    parts = s.split("_")
    return "_".join(parts[:2])


def _is_gap_relevant_to_condition(
    gap: CoverageGap,
    cond: Union[Condition, AnyOfCondition],
) -> bool:
    """Check whether a coverage gap is relevant to a condition (or any_of group)."""
    if isinstance(cond, AnyOfCondition):
        return any(_is_gap_relevant_to_condition(gap, c) for c in cond.any_of)

    if (
        cond.observation_kind.startswith("privacy_manifest")
        or cond.observation_kind.startswith("NSPrivacy")
    ) and "PrivacyInfo.xcprivacy" in gap.locator:
        return True

    if (
        cond.observation_kind.startswith("data_safety")
        and ("data_safety" in gap.locator.lower() or "datasafety" in gap.locator.lower())
    ):
        return True

    gap_prefix  = _kind_prefix(gap.locator)
    kind_prefix = _kind_prefix(cond.observation_kind)
    return gap_prefix == kind_prefix


def _has_relevant_gaps(
    rule: Rule,
    gaps: tuple[CoverageGap, ...],
) -> tuple[bool, tuple[str, ...]]:
    """Return (any_relevant, tuple_of_relevant_reason_codes)."""
    relevant_reasons: list[str] = []
    for gap in gaps:
        for cond in rule.conditions:
            if _is_gap_relevant_to_condition(gap, cond):
                relevant_reasons.append(gap.reason)
                break  # don't double-count per gap

    return bool(relevant_reasons), tuple(sorted(set(relevant_reasons)))


def classify_evidence(
    rule: Rule,
    triggered: bool,
    gaps: tuple[CoverageGap, ...],
    relevant_obs_kinds_present: frozenset[str],
) -> tuple[EvidenceStatus, tuple[str, ...]]:
    """Classify the evidence status for a rule evaluation.

    Args:
        rule: The rule that was evaluated.
        triggered: Whether all top-level conditions evaluated True.
        gaps: Coverage gaps from the ScanResult.
        relevant_obs_kinds_present: Set of observation kinds that had at least
            one observation in the ScanResult (used to detect ABSENT).

    Returns:
        (EvidenceStatus, gap_reasons: tuple[str, ...])

    Classification table
    ─────────────────────────────────────────────────────────────────────────
    REQUIRED rule:
      triggered + no relevant gaps  → SUFFICIENT
      triggered + relevant gaps     → PARTIAL     (fires, but evidence incomplete)
      not triggered + all obs present → SUFFICIENT (clean pass)
      not triggered + relevant gaps → PARTIAL     (inconclusive pass)
      no observations of any kind   → ABSENT

    BEST_EFFORT / ADVISORY rules:
      → always SUFFICIENT (gaps noted in gap_reasons but don't alter status)
    ─────────────────────────────────────────────────────────────────────────
    """
    has_gaps, gap_reasons = _has_relevant_gaps(rule, gaps)

    if rule.evidence_requirement in ("BEST_EFFORT", "ADVISORY"):
        return EvidenceStatus.SUFFICIENT, gap_reasons

    # REQUIRED rule
    # Check whether any observation kind referenced by the rule's conditions
    # was present at all in the scan result.
    required_kinds = _extract_required_kinds(rule)
    any_obs_present = bool(required_kinds & relevant_obs_kinds_present)

    if has_gaps:
        return EvidenceStatus.PARTIAL, gap_reasons

    if not any_obs_present and not triggered:
        return EvidenceStatus.ABSENT, gap_reasons

    return EvidenceStatus.SUFFICIENT, gap_reasons


def _extract_required_kinds(rule: Rule) -> frozenset[str]:
    """Collect all observation_kind values referenced in a rule's conditions."""
    kinds: set[str] = set()
    for cond in rule.conditions:
        if isinstance(cond, AnyOfCondition):
            for c in cond.any_of:
                kinds.add(c.observation_kind)
        else:
            kinds.add(cond.observation_kind)
    return frozenset(kinds)
