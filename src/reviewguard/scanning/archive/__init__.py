"""Archive processing: normalization, index, limits, and safe reader."""

from reviewguard.scanning.archive.normalize import normalize_member_name
from reviewguard.scanning.archive.limits import StreamLimiter, check_entry_count, check_cumulative_uncompressed
from reviewguard.scanning.archive.index import ArchiveIndex, IndexedEntry, build_archive_index
from reviewguard.scanning.archive.reader import SafeArchiveReader

__all__ = [
    "normalize_member_name",
    "StreamLimiter",
    "check_entry_count",
    "check_cumulative_uncompressed",
    "ArchiveIndex",
    "IndexedEntry",
    "build_archive_index",
    "SafeArchiveReader",
]
