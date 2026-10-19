"""Applicability guard — determines whether a Rule applies to a given ScanResult.

Returns (is_applicable: bool, skip_reason: str | None).
No I/O. Pure predicate.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from reviewguard.domain.models import Observation, ScanResult

if TYPE_CHECKING:
    from reviewguard.policy.rule import Rule

# Observation kind used to extract the platform OS version (set by iOS/Android extractors).
_PLATFORM_VERSION_KIND = "platform_version"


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


def is_applicable(rule: "Rule", scan_result: ScanResult) -> tuple[bool, str | None]:
    """Check whether a Rule is applicable to the given ScanResult.

    Returns:
        (True, None)                     — rule applies, proceed to condition evaluation.
        (False, "<reason string>")        — rule is skipped; reason explains why.
    """
    # 1. Platform match
    platform = scan_result.artifact_kind  # "ipa" → ios, "apk" → android
    platform_label = "ios" if platform == "ipa" else "android"

    if platform_label not in rule.platforms:
        return (
            False,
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
                        False,
                        f"Rule {rule.rule_id!r} requires platform >= {rule.min_platform_version}; "
                        f"detected {detected_version!r}.",
                    )
            except ValueError:
                # Unparseable version string — do not skip; evaluate conservatively.
                pass

    return True, None
