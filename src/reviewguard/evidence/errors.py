"""Evidence domain errors."""

from __future__ import annotations


class ExternalEvidenceError(Exception):
    """Base exception for all external evidence operations."""


class IdentityMismatchError(ExternalEvidenceError):
    """Raised when evidence package identity does not match the target artifact."""


class SchemaValidationError(ExternalEvidenceError):
    """Raised when external evidence fails schema or consistency checks."""


class ProvenanceError(ExternalEvidenceError):
    """Raised when evidence provenance is invalid, corrupted, or missing required fields."""
