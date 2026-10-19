"""Archive limits, ratio enforcement, and bomb defenses."""

from reviewguard.domain.errors import TooManyEntriesError, ZipBombError
from reviewguard.domain.models import ScanLimits


class StreamLimiter:
    """Wraps a stream to enforce size and decompression ratio limits dynamically."""

    def __init__(
        self,
        raw_stream,
        limits: ScanLimits,
        compressed_size: int,
    ) -> None:
        self.stream = raw_stream
        self.limits = limits
        self.compressed_size = max(1, compressed_size)
        self.bytes_read = 0

    def read(self, size: int = -1) -> bytes:
        chunk = self.stream.read(size)
        if not chunk:
            return b""

        self.bytes_read += len(chunk)

        # Ratio check on decompression stream when entry is larger than min threshold
        if self.bytes_read > self.limits.ratio_check_min_entry_bytes:
            ratio = self.bytes_read / self.compressed_size
            if ratio > self.limits.max_ratio:
                raise ZipBombError(
                    f"Decompression ratio {ratio:.1f} exceeds max_ratio {self.limits.max_ratio}"
                )

        return chunk


def check_entry_count(entry_count: int, limits: ScanLimits) -> None:
    if entry_count > limits.max_entries:
        raise TooManyEntriesError(
            f"Archive entry count {entry_count} exceeds max_entries {limits.max_entries}"
        )


def check_cumulative_uncompressed(total_bytes: int, limits: ScanLimits) -> None:
    if total_bytes > limits.max_uncompressed_total:
        raise ZipBombError(
            f"Total uncompressed size {total_bytes} exceeds max_uncompressed_total {limits.max_uncompressed_total}"
        )
