"""Remediation enrichment for findings.

Tailors generic rule remediation with affected file paths and evaluates
fix automation feasibility (deterministic patch candidate vs manual guidance).
"""

from __future__ import annotations

from typing import Literal

from reviewguard.findings.models import FindingRemediation, TechnicalEvidence
from reviewguard.policy.rule import Remediation


_PATCH_CANDIDATE_EXTENSIONS: tuple[str, ...] = (
    ".plist",
    ".xcprivacy",
    ".xml",
    ".json",
)


def determine_fix_automation(
    category: str,
    evidence: tuple[TechnicalEvidence, ...],
) -> Literal["manual", "deterministic_patch_candidate", "unsupported"]:
    """Determine whether a finding can be deterministically patched.

    Manifest and configuration declarations (e.g. plist, xml, xcprivacy) are
    candidates for deterministic patches. Code-level refactoring and binary
    symbol changes require manual developer action.
    """
    if category in ("privacy_manifest", "manifest_declaration", "permissions"):
        # If all evidence points to config files or missing manifests
        has_binary_symbol = any(
            e.nature.value == "STATIC_SYMBOL_REFERENCE" for e in evidence
        )
        if not has_binary_symbol:
            return "deterministic_patch_candidate"

    return "manual"


def enrich_remediation(
    remediation: Remediation,
    category: str,
    evidence: tuple[TechnicalEvidence, ...],
) -> FindingRemediation:
    """Enrich rule remediation with concrete finding context."""
    # Extract sorted, deduplicated affected paths
    paths = sorted({e.source_path for e in evidence if e.source_path})

    automation = determine_fix_automation(category, evidence)

    return FindingRemediation(
        summary=remediation.summary,
        steps=remediation.steps,
        documentation_url=remediation.documentation_url,
        affected_paths=tuple(paths),
        fix_automation=automation,
    )
