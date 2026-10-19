"""Archive index, collision tracking, and member metadata."""

import stat
import zipfile
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

from reviewguard.domain.errors import DuplicateEntryError
from reviewguard.domain.gaps import (
    CASE_COLLISION,
    ENCRYPTED_ENTRY,
    UNSUPPORTED_ENTRY_TYPE,
)
from reviewguard.domain.models import Diagnostic, ScanLimits
from reviewguard.scanning.archive.limits import check_cumulative_uncompressed, check_entry_count
from reviewguard.scanning.archive.normalize import normalize_member_name


@dataclass(frozen=True)
class IndexedEntry:
    normalized_path: str
    original_name: str
    is_dir: bool
    is_symlink: bool
    is_encrypted: bool
    uncompressed_size: int
    compressed_size: int
    header_offset: int
    symlink_target: Optional[str] = None
    unsupported_type: bool = False


@dataclass
class ArchiveIndex:
    entries: Dict[str, IndexedEntry]
    diagnostics: List[Diagnostic]
    gaps: List[Tuple[str, str]]  # (locator, reason)


def build_archive_index(zf: zipfile.ZipFile, limits: ScanLimits) -> ArchiveIndex:
    """Build index of archive entries with validation.

    - Rejects ZIP-slip via normalize_member_name
    - Rejects exact duplicate normalized names (E_DUPLICATE_ENTRY)
    - Records case-fold collisions as CASE_COLLISION diagnostic
    - Detects encrypted entries (flag 0x1) and records gap
    - Identifies Unix file modes for symlinks and special files
    - Enforces max_entries and max_uncompressed_total
    """
    entries: Dict[str, IndexedEntry] = {}
    diagnostics: List[Diagnostic] = []
    gaps: List[Tuple[str, str]] = []

    infolist = zf.infolist()
    check_entry_count(len(infolist), limits)

    case_folded_map: Dict[str, str] = {}
    total_uncompressed = 0

    for info in infolist:
        norm_path = normalize_member_name(info.filename)
        # Strip trailing slash for lookup consistency, but flag is_dir
        is_dir = info.is_dir() or norm_path.endswith("/")
        clean_path = norm_path.rstrip("/")

        if clean_path in entries:
            raise DuplicateEntryError(f"Duplicate archive entry: {clean_path}")

        # Case-fold collision check
        folded = clean_path.lower()
        if folded in case_folded_map:
            diagnostics.append(
                Diagnostic(
                    code=CASE_COLLISION,
                    locator=clean_path,
                    detail=f"Case collision between '{clean_path}' and '{case_folded_map[folded]}'",
                )
            )
        else:
            case_folded_map[folded] = clean_path

        total_uncompressed += info.file_size
        check_cumulative_uncompressed(total_uncompressed, limits)

        is_encrypted = bool(info.flag_bits & 0x1)
        if is_encrypted:
            gaps.append((clean_path, ENCRYPTED_ENTRY))

        # Check Unix permissions in external_attr (upper 16 bits)
        mode = info.external_attr >> 16
        is_symlink = stat.S_ISLNK(mode) if mode else False
        is_fifo_or_device = (
            stat.S_ISFIFO(mode)
            or stat.S_ISCHR(mode)
            or stat.S_ISBLK(mode)
            or stat.S_ISSOCK(mode)
        ) if mode else False

        if is_fifo_or_device:
            gaps.append((clean_path, UNSUPPORTED_ENTRY_TYPE))

        symlink_target = None
        if is_symlink:
            try:
                symlink_target = zf.read(info.filename).decode("utf-8", errors="replace")[:1024]
            except Exception:
                symlink_target = None

        entries[clean_path] = IndexedEntry(
            normalized_path=clean_path,
            original_name=info.filename,
            is_dir=is_dir,
            is_symlink=is_symlink,
            is_encrypted=is_encrypted,
            uncompressed_size=info.file_size,
            compressed_size=info.compress_size,
            header_offset=info.header_offset,
            symlink_target=symlink_target,
            unsupported_type=is_fifo_or_device,
        )

    return ArchiveIndex(entries=entries, diagnostics=diagnostics, gaps=gaps)
