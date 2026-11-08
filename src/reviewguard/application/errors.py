"""Application-level error definitions and exit codes."""

from __future__ import annotations


class ApplicationError(Exception):
    """Base exception for application-layer failures."""

    def __init__(self, code: str, detail: str = "", exit_code: int = 1) -> None:
        self.code = code
        self.detail = detail
        self.exit_code = exit_code
        super().__init__(f"{code}: {detail}" if detail else code)


class ValidationError(ApplicationError):
    """Raised when structured input parameters fail validation."""

    def __init__(self, detail: str = "") -> None:
        super().__init__("E_VALIDATION", detail, exit_code=2)


class ArtifactNotFoundError(ApplicationError):
    """Raised when the specified target artifact does not exist on disk."""

    def __init__(self, detail: str = "") -> None:
        super().__init__("E_NOT_FOUND", detail, exit_code=10)


class ArtifactProcessingError(ApplicationError):
    """Raised when the artifact cannot be processed or scanned."""

    def __init__(self, code: str = "E_ARTIFACT_ERROR", detail: str = "", exit_code: int = 14) -> None:
        super().__init__(code, detail, exit_code=exit_code)


class PolicyEvaluationError(ApplicationError):
    """Raised when policy bundle loading or verification fails."""

    def __init__(self, code: str = "E_POLICY_ERROR", detail: str = "", exit_code: int = 3) -> None:
        super().__init__(code, detail, exit_code=exit_code)


class IntegrityVerificationError(ApplicationError):
    """Raised when an assembled report fails tamper-evident integrity verification."""

    def __init__(self, detail: str = "Report cryptographic integrity check failed") -> None:
        super().__init__("E_INTEGRITY_MISMATCH", detail, exit_code=4)

