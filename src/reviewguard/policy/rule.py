"""Policy domain models — Rule, Condition, PolicyBundle, RuleEvaluationResult.

All models are frozen=True, extra="forbid" (via DomainModel base).
Pure domain: no I/O, no YAML parsing here.
"""

from __future__ import annotations

from enum import Enum
from typing import Annotated, Literal, Union

from pydantic import Field, field_validator, model_validator

from reviewguard.domain.models import DomainModel
from reviewguard.policy.catalog import Catalog


# ── Supporting value types ─────────────────────────────────────────────────────

class PolicyReference(DomainModel):
    """Authoritative policy citation attached to a Rule."""
    authority: str
    document: str
    section: str
    url: str


class CatalogReference(DomainModel):
    """Structured link from a Rule or Finding to an authoritative catalog entry."""
    catalog: str
    entry: str


class CatalogSourceReference(DomainModel):
    """Specifies a field in a catalog entry to dynamically extract as condition values."""
    catalog: str
    entry: str
    field: str


class Remediation(DomainModel):
    """Human-readable remediation guidance attached to a Rule."""
    summary: str
    steps: tuple[str, ...]
    documentation_url: str


# ── Conditions ─────────────────────────────────────────────────────────────────

SUPPORTED_OPERATORS: frozenset[str] = frozenset({
    "equals",
    "contains",
    "exists",
    "in",
    "greater_than",
    "less_than",
    "regex_match",
})

# The value field of a Condition may be a scalar, a list (for "in"), or absent.
ConditionValue = str | int | bool | list[str] | None


class Condition(DomainModel):
    """A single predicate evaluated against a set of Observations."""
    observation_kind: str
    operator: str
    value: ConditionValue = None
    negate: bool = False

    @field_validator("operator")
    @classmethod
    def _validate_operator(cls, v: str) -> str:
        if v not in SUPPORTED_OPERATORS:
            raise ValueError(
                f"Unsupported operator '{v}'. "
                f"Supported: {sorted(SUPPORTED_OPERATORS)}"
            )
        return v

    @model_validator(mode="after")
    def _validate_value_for_operator(self) -> "Condition":
        if self.operator == "in":
            if not isinstance(self.value, list):
                raise ValueError("Operator 'in' requires 'value' to be a list of strings.")
        if self.operator == "exists" and self.value is not None:
            raise ValueError("Operator 'exists' must have value: null (None).")
        return self


class AnyOfCondition(DomainModel):
    """A logical OR group — at least one nested Condition must hold."""
    any_of: tuple[Condition, ...]

    @field_validator("any_of")
    @classmethod
    def _non_empty(cls, v: tuple[Condition, ...]) -> tuple[Condition, ...]:
        if len(v) == 0:
            raise ValueError("'any_of' must contain at least one condition.")
        return v


# Top-level condition discriminated union
TopLevelCondition = Annotated[
    Union[AnyOfCondition, Condition],
    Field(discriminator=None),  # structural — pydantic picks by field presence
]


# ── Rule ───────────────────────────────────────────────────────────────────────

SUPPORTED_APPLICABILITY_MODES: frozenset[str] = frozenset({
    "always",
    "evidence_required",
})

SUPPORTED_PREREQUISITE_LOGIC: frozenset[str] = frozenset({
    "any_of",
    "all_of",
})


class ApplicabilitySpec(DomainModel):
    """Explicit applicability prerequisites for a compliance rule."""

    mode: str = "always"
    prerequisite_logic: str = "any_of"
    evidence_kinds: tuple[str, ...] = ()
    target_scope: str | None = None

    @field_validator("mode")
    @classmethod
    def _validate_mode(cls, v: str) -> str:
        if v not in SUPPORTED_APPLICABILITY_MODES:
            raise ValueError(
                f"Unsupported applicability mode '{v}'. "
                f"Supported: {sorted(SUPPORTED_APPLICABILITY_MODES)}"
            )
        return v

    @field_validator("prerequisite_logic")
    @classmethod
    def _validate_prerequisite_logic(cls, v: str) -> str:
        if v not in SUPPORTED_PREREQUISITE_LOGIC:
            raise ValueError(
                f"Unsupported prerequisite logic '{v}'. "
                f"Supported: {sorted(SUPPORTED_PREREQUISITE_LOGIC)}"
            )
        return v

    @field_validator("target_scope")
    @classmethod
    def _validate_target_scope(cls, v: str | None) -> str | None:
        if v is not None and (not isinstance(v, str) or not v.strip()):
            raise ValueError(f"Invalid target scope selector in applicability: {v!r}")
        return v

    @field_validator("evidence_kinds")
    @classmethod
    def _validate_evidence_kinds(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for k in v:
            if not k or not isinstance(k, str) or not k.strip():
                raise ValueError(f"Invalid evidence selector in applicability: {k!r}")
        return v

    @model_validator(mode="after")
    def _validate_mode_requirements(self) -> "ApplicabilitySpec":
        if self.mode == "evidence_required" and len(self.evidence_kinds) == 0:
            raise ValueError("Applicability mode 'evidence_required' requires non-empty 'evidence_kinds'.")
        return self


class Rule(DomainModel):
    """A single declarative compliance rule."""
    rule_id: str
    rule_version: str
    title: str
    platforms: tuple[Literal["ios", "android"], ...]
    min_platform_version: str | None = None
    category: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    confidence: Literal["DEFINITIVE", "PROBABLE", "INDICATIVE"]
    policy_reference: PolicyReference
    catalog_ref: CatalogReference | None = None
    evidence_requirement: Literal["REQUIRED", "BEST_EFFORT", "ADVISORY"]
    applicability: ApplicabilitySpec | None = None
    conditions: tuple[Union[AnyOfCondition, Condition], ...]
    remediation: Remediation

    @field_validator("platforms")
    @classmethod
    def _non_empty_platforms(
        cls, v: tuple[Literal["ios", "android"], ...]
    ) -> tuple[Literal["ios", "android"], ...]:
        if len(v) == 0:
            raise ValueError("'platforms' must list at least one platform.")
        return v

    @field_validator("conditions")
    @classmethod
    def _non_empty_conditions(
        cls, v: tuple[Union[AnyOfCondition, Condition], ...]
    ) -> tuple[Union[AnyOfCondition, Condition], ...]:
        if len(v) == 0:
            raise ValueError("'conditions' must contain at least one condition.")
        return v


# ── PolicyBundle ───────────────────────────────────────────────────────────────

class PolicyBundle(DomainModel):
    """A versioned, immutable collection of Rules and Catalogs."""
    bundle_id: str
    bundle_version: str
    created_at: str   # ISO-8601 date string, e.g. "2026-10-18"
    catalogs_digest: str | None = None
    rules_digest: str | None = None
    catalogs: tuple[Catalog, ...] = ()
    rules: tuple[Rule, ...]

    def get_catalog(self, catalog_id: str) -> Catalog | None:
        """Find a catalog by its catalog_id."""
        for cat in self.catalogs:
            if cat.catalog_id == catalog_id:
                return cat
        return None



# ── EvidenceStatus ────────────────────────────────────────────────────────────

class EvidenceStatus(str, Enum):
    """Classification of how complete the evidence is for a rule evaluation."""
    SUFFICIENT = "SUFFICIENT"   # all relevant observations present, no gaps
    PARTIAL    = "PARTIAL"      # relevant coverage gaps present — result is uncertain
    ABSENT     = "ABSENT"       # no observations of the relevant kinds present at all


# ── RuleEvaluationResult ──────────────────────────────────────────────────────

class RuleEvaluationResult(DomainModel):
    """Output of evaluating a single Rule against a ScanResult."""
    rule_id:              str
    rule_version:         str
    triggered:            bool
    evidence_status:      EvidenceStatus
    matched_observations: tuple[str, ...]   # Observation.id values
    gap_reasons:          tuple[str, ...]   # CoverageGap.reason values
    skipped:              bool = False
    skip_reason:          str | None = None
    applicability:        str = "APPLICABLE"  # APPLICABLE | NOT_APPLICABLE | UNKNOWN
    applicability_reason: str | None = None
