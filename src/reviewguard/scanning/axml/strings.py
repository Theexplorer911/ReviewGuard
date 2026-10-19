"""AXML String Pool decoder supporting UTF-8 and UTF-16."""

from typing import List
from reviewguard.domain.errors import ManifestUnreadableError
from reviewguard.scanning.axml.bounds import BoundedReader

UTF8_FLAG = 0x00000100


class StringPool:
    """Decoded AXML String Pool."""

    def __init__(self, strings: List[str]) -> None:
        self.strings = strings

    def get(self, index: int) -> str:
        if 0 <= index < len(self.strings):
            return self.strings[index]
        return ""


def parse_string_pool(reader: BoundedReader, max_entries: int) -> StringPool:
    """Parse StringPool chunk from reader starting at current position."""
    chunk_start = reader.tell()
    chunk_type = reader.read_u16()
    header_size = reader.read_u16()
    chunk_size = reader.read_u32()

    string_count = reader.read_u32()
    style_count = reader.read_u32()
    flags = reader.read_u32()
    strings_start = reader.read_u32()
    styles_start = reader.read_u32()

    if string_count > max_entries:
        raise ManifestUnreadableError(
            f"String pool count {string_count} exceeds maximum {max_entries}"
        )

    is_utf8 = bool(flags & UTF8_FLAG)

    # Read string offsets
    string_offsets = [reader.read_u32() for _ in range(string_count)]

    # Strings data start relative to chunk_start
    data_start = chunk_start + strings_start

    strings: List[str] = []
    for offset in string_offsets:
        target_pos = data_start + offset
        reader.seek(target_pos)

        if is_utf8:
            # UTF-8: length of string in characters (varint or u8), length in bytes (varint or u8)
            u16len = reader.read_bytes(1)[0]
            if u16len & 0x80:
                u16len = ((u16len & 0x7F) << 8) | reader.read_bytes(1)[0]

            u8len = reader.read_bytes(1)[0]
            if u8len & 0x80:
                u8len = ((u8len & 0x7F) << 8) | reader.read_bytes(1)[0]

            str_bytes = reader.read_bytes(u8len)
            strings.append(str_bytes.decode("utf-8", errors="replace"))
        else:
            # UTF-16LE: length in u16s
            u16len = reader.read_u16()
            if u16len & 0x8000:
                u16len = ((u16len & 0x7FFF) << 16) | reader.read_u16()

            str_bytes = reader.read_bytes(u16len * 2)
            strings.append(str_bytes.decode("utf-16le", errors="replace"))

    # Seek to end of chunk
    reader.seek(chunk_start + chunk_size)
    return StringPool(strings)
