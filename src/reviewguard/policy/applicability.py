"""Applicability guard — determines whether a Rule applies to a given ScanResult.

Returns (Applicability, reason: str | None).
No I/O. Pure predicate.
"""

from __future__ import annotations

from enum import Enum
from typing import TYPE_CHECKING

from reviewguard.domain.models import Observation, ScanResult

if TYPE_CHECKING:
    from reviewguard.policy.rule import Rule

# Observation kind used to extract the platform OS version (set by iOS/Android extractors).
_PLATFORM_VERSION_KIND = "platform_version"


class Applicability(str, Enum):
    """Semantic states for policy applicability."""

    APPLICABLE = "APPLICABLE"          # Supported evidence establishes obligation applies
    NOT_APPLICABLE = "NOT_APPLICABLE"  # Supported evidence establishes obligation does not apply
    UNKNOWN = "UNKNOWN"                # Available evidence cannot establish either conclusion


def _extract_platform_version(observations: tuple[Observation, ...]) -> str | None:
    """Return the first platform_version observation value as a string, or None."""
    for obs in observations:
        if obs.kind == _PLATFORM_VERSION_KIND and isinstance(obs.value, str):
            return obs.value
    return None


def _parse_version(version_str: str) -> tuple[int, ...]:
    """Parse a dotted version string into a tuple of ints for comparison.

    '14.2' → (14, 2)
    '34'   → (34,)
    Raises ValueError on non-numeric segments.
    """
    parts = version_str.strip().split(".")
    return tuple(int(p) for p in parts)


def _matches_scope(scope: str, target_scope: str | None) -> bool:
    """Check if an observation or gap locator/path matches the target scope."""
    if not target_scope:
        return True

    # App root scope convention:
    # Matches "Payload/..." or root files, but NOT embedded frameworks inside "Frameworks/" or "PlugIns/"
    if target_scope in ("app_root", "Payload"):
        if "Frameworks/" in scope or "PlugIns/" in scope:
            return False
        return (
            scope.startswith("Payload")
            or target_scope in scope
            or not "/" in scope
            or "app_root" in scope
        )

    # Specific component scope (e.g. "Frameworks/MySDK.framework")
    return scope.startswith(target_scope) or target_scope in scope


def evaluate_applicability(rule: "Rule", scan_result: ScanResult) -> tuple[Applicability, str | None]:
    """Determine whether the requirement represented by a Rule applies to the given ScanResult.

    Semantic states:
      - APPLICABLE: Supported evidence establishes that the obligation applies.
      - NOT_APPLICABLE: Supported and sufficiently complete evidence establishes that the
        obligation does not apply within the defined rule scope.
      - UNKNOWN: The available evidence cannot establish either conclusion.
    """
    # 1. Platform match
    platform = scan_result.artifact_kind  # "ipa" → ios, "apk" → android
    platform_label = "ios" if platform == "ipa" else "android"

    if platform_label not in rule.platforms:
        return (
            Applicability.NOT_APPLICABLE,
            f"Rule {rule.rule_id!r} targets {list(rule.platforms)!r}; "
            f"artifact is {platform_label!r}.",
        )

    # 2. Minimum platform version guard (optional)
    if rule.min_platform_version is not None:
        detected_version = _extract_platform_version(scan_result.observations)
        if detected_version is not None:
            try:
                detected = _parse_version(detected_version)
                minimum  = _parse_version(rule.min_platform_version)
                if detected < minimum:
                    return (
                        Applicability.NOT_APPLICABLE,
                        f"Rule {rule.rule_id!r} requires platform >= {rule.min_platform_version}; "
                        f"detected {detected_version!r}.",
                    )
            except ValueError:
                # Unparseable version string — do not skip; evaluate conservatively.
                pass

    # 3. Explicit rule applicability prerequisites
    spec = getattr(rule, "applicability", None)
    if spec is None or getattr(spec, "mode", "always") == "always":
        return Applicability.APPLICABLE, None

    if spec.mode == "evidence_required":
        # Check for relevant coverage gaps that prevent establishing applicability
        relevant_gaps: list[str] = []
        for gap in scan_result.coverage_gaps:
            gap_locator = gap.locator or ""
            matches_target = _matches_scope(gap_locator, spec.target_scope)
            matches_kind = any(k in gap_locator for k in spec.evidence_kinds)
            if matches_target or matches_kind:
                relevant_gaps.append(gap.reason)

        # Check for explicit non-applicability evidence
        for obs in scan_result.observations:
            if (
                obs.kind in (f"{rule.rule_id}_applicable", "obligation_applicable")
                and obs.value is False
            ):
                if relevant_gaps:
                    return (
                        Applicability.UNKNOWN,
                        f"Non-applicability could not be verified due to coverage gaps: {relevant_gaps}",
                    )
                return (
                    Applicability.NOT_APPLICABLE,
                    f"Explicit evidence '{obs.kind}' establishes non-applicability for {rule.rule_id}.",
                )

        # Collect satisfied evidence kinds within matching target scope
        found_kinds: set[str] = set()
        for obs in scan_result.observations:
            if obs.kind in spec.evidence_kinds and obs.value is not False and obs.value is not None:
                obs_scope = obs.source_path or obs.locator or ""
                if _matches_scope(obs_scope, spec.target_scope):
                    found_kinds.add(obs.kind)

        logic = getattr(spec, "prerequisite_logic", "any_of")
        if logic == "all_of":
            missing_kinds = [k for k in spec.evidence_kinds if k not in found_kinds]
            if not missing_kinds:
                return Applicability.APPLICABLE, None
            if relevant_gaps:
                return (
                    Applicability.UNKNOWN,
                    f"Required applicability evidence incomplete due to coverage gaps ({relevant_gaps}): missing {missing_kinds}",
                )
            return (
                Applicability.UNKNOWN,
                f"Required applicability evidence incomplete for kinds: {missing_kinds} (all required)",
            )
        else:  # "any_of"
            if found_kinds:
                return Applicability.APPLICABLE, None
            if relevant_gaps:
                return (
                    Applicability.UNKNOWN,
                    f"Required applicability evidence unavailable due to coverage gaps ({relevant_gaps}): {list(spec.evidence_kinds)}",
                )
            return (
                Applicability.UNKNOWN,
                f"Required applicability evidence unavailable for kinds: {list(spec.evidence_kinds)}",
            )

    return Applicability.APPLICABLE, None


def is_applicable(rule: "Rule", scan_result: ScanResult) -> tuple[bool, str | None]:
    """Backward-compatible boolean applicability check."""
    status, reason = evaluate_applicability(rule, scan_result)
    return (status == Applicability.APPLICABLE), reason
