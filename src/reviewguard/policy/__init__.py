"""Policy Engine public surface.

Usage:
    from reviewguard.policy import load_bundle, evaluate

    bundle = load_bundle()                     # loads from bundled resources
    results = evaluate(scan_result, bundle)    # pure, deterministic
"""

from reviewguard.policy.bundle import PolicyBundle
from reviewguard.policy.engine import evaluate
from reviewguard.policy.errors import (
    ApplicabilityError,
    BundleFileTooLargeError,
    BundleLoadError,
    BundleManifestInvalidError,
    OperatorError,
    OperatorTypeMismatchError,
    PolicyEngineError,
    RegexPatternError,
    RuleSchemaInvalidError,
    UnknownOperatorError,
)
from reviewguard.policy.loader import load_bundle
from reviewguard.policy.rule import (
    AnyOfCondition,
    Condition,
    EvidenceStatus,
    PolicyReference,
    Remediation,
    Rule,
    RuleEvaluationResult,
)

__all__ = [
    # Core API
    "load_bundle",
    "evaluate",
    # Models
    "PolicyBundle",
    "Rule",
    "Condition",
    "AnyOfCondition",
    "PolicyReference",
    "Remediation",
    "EvidenceStatus",
    "RuleEvaluationResult",
    # Errors
    "PolicyEngineError",
    "BundleLoadError",
    "BundleManifestInvalidError",
    "BundleFileTooLargeError",
    "RuleSchemaInvalidError",
    "OperatorError",
    "UnknownOperatorError",
    "OperatorTypeMismatchError",
    "RegexPatternError",
    "ApplicabilityError",
]
