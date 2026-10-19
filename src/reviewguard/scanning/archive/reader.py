"""Safe, streamed, read-only ZIP archive reader."""

import zipfile
from typing import BinaryIO, List, Optional, Tuple

from reviewguard.domain.errors import CorruptError
from reviewguard.domain.gaps import SIZE_LIMIT
from reviewguard.domain.models import Diagnostic, ScanLimits
from reviewguard.scanning.archive.index import ArchiveIndex, IndexedEntry, build_archive_index
from reviewguard.scanning.archive.limits import StreamLimiter


class SafeArchiveReader:
    """Safe read-only archive reader that never extracts files to disk."""

    def __init__(self, handle: BinaryIO, limits: ScanLimits) -> None:
        self.handle = handle
        self.limits = limits

        pos = handle.tell()
        try:
            handle.seek(0)
            try:
                self.zf = zipfile.ZipFile(handle, "r")
            except zipfile.BadZipFile as e:
                raise CorruptError(f"Corrupt ZIP file: {e}")
        finally:
            handle.seek(pos)

        self.index: ArchiveIndex = build_archive_index(self.zf, limits)

    @property
    def entries(self) -> dict[str, IndexedEntry]:
        return self.index.entries

    @property
    def diagnostics(self) -> List[Diagnostic]:
        return self.index.diagnostics

    @property
    def gaps(self) -> List[Tuple[str, str]]:
        return self.index.gaps

    def has_entry(self, path: str) -> bool:
        clean = path.strip("/")
        return clean in self.index.entries

    def get_entry(self, path: str) -> Optional[IndexedEntry]:
        clean = path.strip("/")
        return self.index.entries.get(clean)

    def list_dir(self, prefix: str = "") -> List[str]:
        clean = prefix.strip("/")
        if clean:
            prefix_match = clean + "/"
            return [
                name for name in self.index.entries.keys()
                if name.startswith(prefix_match)
            ]
        return list(self.index.entries.keys())

    def read_stream(self, path: str) -> Tuple[Optional[bytes], Optional[str]]:
        """Read an archive entry within safety limits.

        Returns (content_bytes, gap_reason_if_any).
        If entry exceeds max_entry_read_bytes, returns (None, 'size_limit').
        """
        clean = path.strip("/")
        entry = self.index.entries.get(clean)
        if not entry:
            return None, "not_found"

        if entry.is_encrypted:
            return None, "encrypted_entry"
        if entry.unsupported_type:
            return None, "unsupported_entry_type"

        if entry.uncompressed_size > self.limits.max_entry_read_bytes:
            return None, SIZE_LIMIT

        raw_stream = self.zf.open(entry.original_name, "r")
        limiter = StreamLimiter(raw_stream, self.limits, entry.compressed_size)

        content = limiter.read(self.limits.max_entry_read_bytes + 1)
        if len(content) > self.limits.max_entry_read_bytes:
            return None, SIZE_LIMIT

        return content, None

    def read_entry(self, path: str, max_bytes: Optional[int] = None) -> bytes:
        content, gap = self.read_stream(path)
        if gap == SIZE_LIMIT:
            from reviewguard.domain.errors import TooLargeError
            raise TooLargeError(f"Entry {path} exceeds size limit")
        return content or b""
