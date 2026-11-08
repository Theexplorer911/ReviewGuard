"""Official Google Play Data Safety CSV schema definitions."""

from __future__ import annotations

EXPECTED_CSV_COLUMNS: tuple[str, ...] = (
    "Question ID",
    "Response",
    "Response value",
    "Answer requirement",
    "Question label",
)

MAX_CSV_BYTES: int = 10 * 1024 * 1024  # 10 MB limit
MAX_CSV_ROWS: int = 10_000
