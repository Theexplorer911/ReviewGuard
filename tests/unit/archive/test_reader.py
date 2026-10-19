"""Unit tests for archive path normalization and safe reader."""

import io
import zipfile
import pytest
from reviewguard.domain.errors import (
    DuplicateEntryError,
    TooManyEntriesError,
    UnsafeEntry,
    ZipBombError,
    ZipSlipError,
)
from reviewguard.domain.models import ScanLimits
from reviewguard.scanning.archive.normalize import normalize_member_name
from reviewguard.scanning.archive.reader import SafeArchiveReader


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("file.txt", "file.txt"),
        ("dir/file.txt", "dir/file.txt"),
        ("dir/./file.txt", "dir/file.txt"),
        ("dir//file.txt", "dir/file.txt"),
        ("Payload/App.app/Info.plist", "Payload/App.app/Info.plist"),
    ],
)
def test_normalize_valid(raw: str, expected: str):
    assert normalize_member_name(raw) == expected


@pytest.mark.parametrize(
    "hostile",
    [
        "../traversal.txt",
        "sub/../../escape",
        "/absolute/path",
        "C:/windows/system32",
        "sub\\backslash.txt",
        "null\x00byte",
        "ctrl\x1fchar",
        "",
    ],
)
def test_normalize_hostile_raises(hostile: str):
    with pytest.raises(UnsafeEntry):
        normalize_member_name(hostile)


def test_reader_valid_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("test.txt", b"hello world")
        zf.writestr("sub/nested.txt", b"nested content")
    buf.seek(0)

    reader = SafeArchiveReader(buf, ScanLimits())
    assert reader.has_entry("test.txt")
    assert reader.read_entry("test.txt") == b"hello world"
    assert reader.has_entry("sub/nested.txt")
    assert reader.read_entry("sub/nested.txt") == b"nested content"


def test_reader_case_collision_emits_diagnostic():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("file.txt", b"version 1")
        zf.writestr("FILE.txt", b"version 2")
    buf.seek(0)

    reader = SafeArchiveReader(buf, ScanLimits())
    diag_codes = [d.code for d in reader.index.diagnostics]
    assert "case_collision" in diag_codes


def test_reader_ratio_bomb():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        # 12 MB of zeroes
        zf.writestr("huge.txt", b"\x00" * (12 * 1024 * 1024))
    buf.seek(0)

    limits = ScanLimits(max_ratio=10, ratio_check_min_entry_bytes=1024 * 1024)
    reader = SafeArchiveReader(buf, limits)
    with pytest.raises(ZipBombError):
        reader.read_entry("huge.txt")


def test_reader_entry_metadata_and_list_dir():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("root.txt", b"root")
        zf.writestr("folder/sub1.txt", b"sub1")
        zf.writestr("folder/sub2.txt", b"sub2")
    buf.seek(0)

    reader = SafeArchiveReader(buf, ScanLimits())
    assert reader.get_entry("root.txt") is not None
    assert reader.get_entry("nonexistent.txt") is None
    assert len(reader.entries) == 3
    assert len(reader.list_dir("folder")) == 2
    assert len(reader.list_dir()) == 3
    assert len(reader.diagnostics) == 0
    assert len(reader.gaps) == 0


def test_reader_read_stream_not_found():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("root.txt", b"root")
    buf.seek(0)

    reader = SafeArchiveReader(buf, ScanLimits())
    content, gap = reader.read_stream("missing.txt")
    assert content is None
    assert gap == "not_found"


def test_limits_helpers():
    from reviewguard.scanning.archive.limits import (
        check_cumulative_uncompressed,
        check_entry_count,
    )
    from reviewguard.domain.errors import TooManyEntriesError, ZipBombError
    limits = ScanLimits(max_entries=5, max_uncompressed_total=100)
    check_entry_count(5, limits)
    with pytest.raises(TooManyEntriesError):
        check_entry_count(6, limits)

    check_cumulative_uncompressed(100, limits)
    with pytest.raises(ZipBombError):
        check_cumulative_uncompressed(101, limits)
