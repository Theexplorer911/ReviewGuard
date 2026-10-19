"""Tests for malicious archives and error codes."""

import io
import pytest
from reviewguard.domain.errors import (
    UnsafeEntry,
    ZipBombError,
    ZipSlipError,
)
from reviewguard.domain.models import ScanLimits
from reviewguard.scanning.archive.reader import SafeArchiveReader
from tools.make_malicious_fixtures import (
    create_case_collision_archive,
    create_ratio_bomb_archive,
    create_traversal_archive,
)


def test_malicious_traversal():
    archive_bytes = create_traversal_archive()
    with pytest.raises(UnsafeEntry) as exc:
        SafeArchiveReader(io.BytesIO(archive_bytes), ScanLimits())
    assert exc.value.code == "E_ZIP_SLIP"


def test_malicious_ratio_bomb():
    archive_bytes = create_ratio_bomb_archive()
    limits = ScanLimits(max_ratio=10, ratio_check_min_entry_bytes=1024 * 1024)
    reader = SafeArchiveReader(io.BytesIO(archive_bytes), limits)
    with pytest.raises(ZipBombError) as exc:
        reader.read_entry("bomb.txt")
    assert exc.value.code == "E_ZIP_BOMB"


def test_malicious_case_collision():
    archive_bytes = create_case_collision_archive()
    reader = SafeArchiveReader(io.BytesIO(archive_bytes), ScanLimits())
    codes = [d.code for d in reader.index.diagnostics]
    assert "case_collision" in codes
