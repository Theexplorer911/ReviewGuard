"""Bounded buffer reader for AXML parsing.

Every offset, slice, and read is strictly checked against buffer length.
Any violation raises ManifestUnreadableError.
"""

import struct
from reviewguard.domain.errors import ManifestUnreadableError


class BoundedReader:
    """Read binary data with strict bounds checking."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.length = len(data)
        self.pos = 0

    def tell(self) -> int:
        return self.pos

    def seek(self, pos: int) -> None:
        if not (0 <= pos <= self.length):
            raise ManifestUnreadableError(f"Seek position {pos} out of bounds (len: {self.length})")
        self.pos = pos

    def remaining(self) -> int:
        return self.length - self.pos

    def read_bytes(self, count: int) -> bytes:
        if count < 0 or self.pos + count > self.length:
            raise ManifestUnreadableError(
                f"Read of {count} bytes exceeds buffer bound at pos {self.pos} (len: {self.length})"
            )
        res = self.data[self.pos : self.pos + count]
        self.pos += count
        return res

    def read_u16(self) -> int:
        raw = self.read_bytes(2)
        return struct.unpack("<H", raw)[0]

    def read_u32(self) -> int:
        raw = self.read_bytes(4)
        return struct.unpack("<I", raw)[0]

    def read_i32(self) -> int:
        raw = self.read_bytes(4)
        return struct.unpack("<i", raw)[0]

    def slice_at(self, offset: int, length: int) -> bytes:
        if offset < 0 or length < 0 or offset + length > self.length:
            raise ManifestUnreadableError(
                f"Slice ({offset}:{offset+length}) exceeds bounds (len: {self.length})"
            )
        return self.data[offset : offset + length]
