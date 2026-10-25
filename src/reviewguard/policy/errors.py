"""Policy Engine error hierarchy.

All exceptions carry .code, .detail, and optional .rule_id.
"""


class PolicyEngineError(Exception):
    """Base class for all policy engine errors."""

    def __init__(self, code: str, detail: str = "", rule_id: str | None = None) -> None:
        self.code = code
        self.detail = detail
        self.rule_id = rule_id
        msg = f"[{code}]"
        if rule_id:
            msg += f" rule={rule_id}"
        if detail:
            msg += f" {detail}"
        super().__init__(msg)


# ── Bundle Loading ─────────────────────────────────────────────────────────────

class BundleLoadError(PolicyEngineError):
    """Failed to load or validate a policy bundle."""

    def __init__(self, detail: str = "", rule_id: str | None = None) -> None:
        super().__init__("E_BUNDLE_LOAD", detail, rule_id)


class BundleManifestInvalidError(BundleLoadError):
    """Bundle manifest (bundle.yaml) failed schema validation."""

    def __init__(self, detail: str = "") -> None:
        super().__init__(detail, rule_id=None)
        self.code = "E_BUNDLE_MANIFEST_INVALID"


class RuleSchemaInvalidError(BundleLoadError):
    """An individual rule YAML file failed schema validation."""

    def __init__(self, detail: str = "", rule_id: str | None = None) -> None:
        super().__init__(detail, rule_id)
        self.code = "E_RULE_SCHEMA_INVALID"


class BundleFileTooLargeError(BundleLoadError):
    """A rule or bundle file exceeds the maximum allowed size."""

    def __init__(self, detail: str = "", rule_id: str | None = None) -> None:
        super().__init__(detail, rule_id)
        self.code = "E_BUNDLE_FILE_TOO_LARGE"


# ── Operator Errors ────────────────────────────────────────────────────────────

class OperatorError(PolicyEngineError):
    """An operator evaluation error."""

    def __init__(self, code: str, detail: str = "", rule_id: str | None = None) -> None:
        super().__init__(code, detail, rule_id)


class UnknownOperatorError(OperatorError):
    """An unrecognised operator was referenced in a rule condition."""

    def __init__(self, detail: str = "", rule_id: str | None = None) -> None:
        super().__init__("E_UNKNOWN_OPERATOR", detail, rule_id)


class OperatorTypeMismatchError(OperatorError):
    """The observation value type is incompatible with the operator."""

    def __init__(self, detail: str = "", rule_id: str | None = None) -> None:
        super().__init__("E_OPERATOR_TYPE_MISMATCH", detail, rule_id)


class RegexPatternError(OperatorError):
    """A regex_match pattern is invalid or potentially catastrophic."""

    def __init__(self, detail: str = "", rule_id: str | None = None) -> None:
        super().__init__("E_REGEX_PATTERN", detail, rule_id)


# ── Applicability Errors ───────────────────────────────────────────────────────

class ApplicabilityError(PolicyEngineError):
    """An internal guard failure during applicability checking."""

    def __init__(self, detail: str = "", rule_id: str | None = None) -> None:
        super().__init__("E_APPLICABILITY", detail, rule_id)


# ── Catalog Errors ─────────────────────────────────────────────────────────────

class CatalogError(BundleLoadError):
    """Base class for errors relating to authoritative catalogs."""

    def __init__(self, code: str, detail: str = "", rule_id: str | None = None) -> None:
        super().__init__(detail, rule_id)
        self.code = code


class CatalogNotFoundError(CatalogError):
    """A referenced catalog ID does not exist in the bundle."""

    def __init__(self, catalog_id: str, rule_id: str | None = None) -> None:
        super().__init__(
            "E_CATALOG_NOT_FOUND",
            f"Catalog '{catalog_id}' was not found in the loaded policy bundle.",
            rule_id=rule_id,
        )


class CatalogEntryNotFoundError(CatalogError):
    """A referenced catalog entry ID does not exist in the catalog."""

    def __init__(self, catalog_id: str, entry_id: str, rule_id: str | None = None) -> None:
        super().__init__(
            "E_CATALOG_ENTRY_NOT_FOUND",
            f"Entry '{entry_id}' was not found in catalog '{catalog_id}'.",
            rule_id=rule_id,
        )


class CatalogReferenceError(CatalogError):
    """A catalog_source field reference is invalid or could not be resolved."""

    def __init__(self, detail: str, rule_id: str | None = None) -> None:
        super().__init__("E_CATALOG_REFERENCE_INVALID", detail, rule_id=rule_id)


class CatalogDigestMismatchError(CatalogError):
    """Catalog content does not match expected SHA-256 digest in bundle.yaml."""

    def __init__(self, expected: str, actual: str) -> None:
        super().__init__(
            "E_CATALOG_DIGEST_MISMATCH",
            f"Catalogs SHA-256 mismatch. Expected {expected}, got {actual}.",
        )

