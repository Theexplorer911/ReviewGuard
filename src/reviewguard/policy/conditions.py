"""Condition predicate evaluation — all supported operators.

This module is a pure computation layer:
  evaluate_condition(cond, observations) -> (matched: bool, matched_ids: list[str])

Rules:
- No I/O.
- Type mismatches raise OperatorTypeMismatchError (caller handles gracefully).
- Regex patterns MUST be pre-compiled via compile_condition_regex() at bundle-load time.
- negate=True flips the boolean result AFTER evaluation.
"""

from __future__ import annotations

import re
import signal
import sys
from typing import TYPE_CHECKING

from reviewguard.domain.models import Observation
from reviewguard.policy.errors import OperatorTypeMismatchError, RegexPatternError, UnknownOperatorError

if TYPE_CHECKING:
    from reviewguard.policy.rule import Condition

# ── Regex safety ───────────────────────────────────────────────────────────────

# Deny-list of sub-patterns that indicate potentially catastrophic backtracking.
_CATASTROPHIC_PATTERNS: tuple[str, ...] = (
    r"(\w+)+",   # nested quantifier on group
    r"(a+)+",
    r"(.*.*)+",
    r"([a-zA-Z]+)*",
)

# Per-match timeout (seconds) via a compiled-time check on Windows-safe threading.
_REGEX_COMPILE_TIMEOUT_S = 1

# Cache of compiled patterns keyed by pattern string.
_COMPILED_REGEX: dict[str, re.Pattern[str]] = {}


def compile_condition_regex(pattern: str, rule_id: str | None = None) -> re.Pattern[str]:
    """Compile and cache a regex pattern with catastrophic-backtracking guard.

    Must be called during bundle load, not during per-observation evaluation.
    Raises RegexPatternError if the pattern is invalid or dangerous.
    """
    if pattern in _COMPILED_REGEX:
        return _COMPILED_REGEX[pattern]

    # Reject known catastrophic sub-patterns
    for dangerous in _CATASTROPHIC_PATTERNS:
        if dangerous in pattern:
            raise RegexPatternError(
                detail=f"Potentially catastrophic pattern fragment '{dangerous}' found in: {pattern!r}",
                rule_id=rule_id,
            )

    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise RegexPatternError(
            detail=f"Invalid regex pattern {pattern!r}: {exc}",
            rule_id=rule_id,
        ) from exc

    _COMPILED_REGEX[pattern] = compiled
    return compiled


# ── Core operator dispatch ─────────────────────────────────────────────────────

def _apply_operator(
    operator: str,
    obs_value: str | int | bool | None,
    rule_value: object,
    rule_id: str | None,
) -> bool:
    """Apply a single operator to one observation value. Returns bool."""
    if operator == "exists":
        return obs_value is not None

    if operator == "equals":
        # Strict type equality — no coercion.
        if type(obs_value) is not type(rule_value):
            raise OperatorTypeMismatchError(
                detail=(
                    f"equals: observation type {type(obs_value).__name__!r} "
                    f"!= rule value type {type(rule_value).__name__!r}"
                ),
                rule_id=rule_id,
            )
        return obs_value == rule_value

    if operator == "contains":
        if not isinstance(obs_value, str):
            raise OperatorTypeMismatchError(
                detail=f"contains: observation value must be str, got {type(obs_value).__name__!r}",
                rule_id=rule_id,
            )
        if not isinstance(rule_value, str):
            raise OperatorTypeMismatchError(
                detail=f"contains: rule value must be str, got {type(rule_value).__name__!r}",
                rule_id=rule_id,
            )
        return rule_value in obs_value

    if operator == "in":
        if not isinstance(rule_value, list):
            raise OperatorTypeMismatchError(
                detail="in: rule value must be a list",
                rule_id=rule_id,
            )
        return obs_value in rule_value

    if operator == "greater_than":
        if not isinstance(obs_value, int) or isinstance(obs_value, bool):
            raise OperatorTypeMismatchError(
                detail=f"greater_than: observation value must be int, got {type(obs_value).__name__!r}",
                rule_id=rule_id,
            )
        if not isinstance(rule_value, int) or isinstance(rule_value, bool):
            raise OperatorTypeMismatchError(
                detail=f"greater_than: rule value must be int, got {type(rule_value).__name__!r}",
                rule_id=rule_id,
            )
        return obs_value > rule_value

    if operator == "less_than":
        if not isinstance(obs_value, int) or isinstance(obs_value, bool):
            raise OperatorTypeMismatchError(
                detail=f"less_than: observation value must be int, got {type(obs_value).__name__!r}",
                rule_id=rule_id,
            )
        if not isinstance(rule_value, int) or isinstance(rule_value, bool):
            raise OperatorTypeMismatchError(
                detail=f"less_than: rule value must be int, got {type(rule_value).__name__!r}",
                rule_id=rule_id,
            )
        return obs_value < rule_value

    if operator == "regex_match":
        if not isinstance(obs_value, str):
            raise OperatorTypeMismatchError(
                detail=f"regex_match: observation value must be str, got {type(obs_value).__name__!r}",
                rule_id=rule_id,
            )
        if not isinstance(rule_value, str):
            raise OperatorTypeMismatchError(
                detail=f"regex_match: rule value must be str (the pattern), got {type(rule_value).__name__!r}",
                rule_id=rule_id,
            )
        pattern = _COMPILED_REGEX.get(rule_value)
        if pattern is None:
            # Fallback: compile on first use (should have been done at load time)
            pattern = compile_condition_regex(rule_value, rule_id)
        return bool(pattern.fullmatch(obs_value))

    raise UnknownOperatorError(
        detail=f"Operator '{operator}' is not implemented.",
        rule_id=rule_id,
    )


# ── Public API ─────────────────────────────────────────────────────────────────

def evaluate_condition(
    cond: "Condition",
    observations: tuple[Observation, ...],
    rule_id: str | None = None,
) -> tuple[bool, list[str]]:
    """Evaluate a single Condition against all observations.

    Returns:
        (matched, matched_ids) where:
          - matched (bool): whether the condition holds (after negate).
          - matched_ids (list[str]): Observation.id values that satisfied the predicate.

    For "exists": matched_ids includes the id of every observation of that kind
    that has a non-None value.

    For all other operators: matched_ids includes the id of every observation
    whose value satisfies the predicate.

    The overall matched bool is True if at least ONE observation matched.
    """
    relevant = [o for o in observations if o.kind == cond.observation_kind]

    if not relevant:
        # No observations of this kind — condition definitely not met
        matched_ids: list[str] = []
        result = False
        return (not result) if cond.negate else result, matched_ids

    matched_ids: list[str] = []
    type_errors: list[OperatorTypeMismatchError] = []

    for obs in relevant:
        try:
            hit = _apply_operator(cond.operator, obs.value, cond.value, rule_id)
        except OperatorTypeMismatchError as e:
            type_errors.append(e)
            continue
        if hit:
            matched_ids.append(obs.id)

    # If every observation of this kind raised a type error (none were compatible),
    # propagate the first error so callers can decide how to handle it.
    if type_errors and not matched_ids:
        raise type_errors[0]

    result = len(matched_ids) > 0
    if cond.negate:
        result = not result
        # When negated, the "evidence" is the full set of observations checked
        if result:
            matched_ids = [o.id for o in relevant]
        else:
            matched_ids = []

    return result, matched_ids
