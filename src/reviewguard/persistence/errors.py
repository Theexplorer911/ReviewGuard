"""Typed exceptions for ReviewGuard persistence layer."""

from __future__ import annotations


class PersistenceError(Exception):
    """Base exception for persistence-layer operations."""

    def __init__(self, message: str = "") -> None:
        super().__init__(message)


class RecordNotFoundError(PersistenceError):
    """Raised when an expected database record (scan, report, diff) is not found."""


class DatabaseCorruptedError(PersistenceError):
    """Raised when SQLite database integrity check fails or report payload fails tamper verification."""
