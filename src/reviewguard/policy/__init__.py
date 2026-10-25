"""Policy Engine public surface.

Usage:
    from reviewguard.policy import load_bundle, evaluate

    bundle = load_bundle()                     # loads from bundled resources
    results = evaluate(scan_result, bundle)    # pure, deterministic
"""

from reviewguard.policy.bundle import PolicyBundle
from reviewguard.policy.catalog import (
    ApiReasonCatalogEntry,
    BaseCatalogEntry,
    Catalog,
    CatalogEntry,
    GuidelineCatalogEntry,
    PermissionCatalogEntry,
    ReasonCodeItem,
    TargetSdkCatalogEntry,
)
from reviewguard.policy.engine import evaluate
from reviewguard.policy.errors import (
    ApplicabilityError,
    BundleFileTooLargeError,
    BundleLoadError,
    BundleManifestInvalidError,
    CatalogDigestMismatchError,
    CatalogEntryNotFoundError,
    CatalogError,
    CatalogNotFoundError,
    CatalogReferenceError,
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
    CatalogReference,
    CatalogSourceReference,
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
    "CatalogReference",
    "CatalogSourceReference",
    "Remediation",
    "EvidenceStatus",
    "RuleEvaluationResult",
    # Catalogs
    "Catalog",
    "CatalogEntry",
    "BaseCatalogEntry",
    "ApiReasonCatalogEntry",
    "PermissionCatalogEntry",
    "TargetSdkCatalogEntry",
    "GuidelineCatalogEntry",
    "ReasonCodeItem",
    # Errors
    "PolicyEngineError",
    "BundleLoadError",
    "BundleManifestInvalidError",
    "BundleFileTooLargeError",
    "RuleSchemaInvalidError",
    "CatalogError",
    "CatalogNotFoundError",
    "CatalogEntryNotFoundError",
    "CatalogReferenceError",
    "CatalogDigestMismatchError",
    "OperatorError",
    "UnknownOperatorError",
    "OperatorTypeMismatchError",
    "RegexPatternError",
    "ApplicabilityError",
]

