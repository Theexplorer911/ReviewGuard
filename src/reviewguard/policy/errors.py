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
