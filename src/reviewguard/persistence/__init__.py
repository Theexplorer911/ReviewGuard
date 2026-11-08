"""Persistence package for ReviewGuard local SQLite storage and history."""

from reviewguard.persistence.connection import DatabaseManager, default_db_path
from reviewguard.persistence.errors import (
    DatabaseCorruptedError,
    PersistenceError,
    RecordNotFoundError,
)
from reviewguard.persistence.models import (
    FeedbackItem,
    FeedbackStatus,
    HistoryFilter,
    ReportRecordSummary,
    ScanRecordSummary,
)
from reviewguard.persistence.repository import SQLiteRepository

__all__ = [
    "DatabaseCorruptedError",
    "DatabaseManager",
    "FeedbackItem",
    "FeedbackStatus",
    "HistoryFilter",
    "PersistenceError",
    "RecordNotFoundError",
    "ReportRecordSummary",
    "SQLiteRepository",
    "ScanRecordSummary",
    "default_db_path",
]
