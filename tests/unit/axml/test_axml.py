"""Unit tests for binary AXML manifest decoder."""

import struct
import pytest
from reviewguard.domain.errors import ManifestUnreadableError
from reviewguard.domain.models import ScanLimits
from reviewguard.scanning.axml.decoder import parse_axml
from reviewguard.scanning.axml.resource_ids import resolve_android_attribute_name
from reviewguard.scanning.axml.strings import StringPool


def test_resource_id_resolution():
    assert resolve_android_attribute_name(0x01010003) == "android:name"
    assert resolve_android_attribute_name(0x0101020B) == "android:minSdkVersion"
    assert resolve_android_attribute_name(0x0101020C) == "android:targetSdkVersion"
    assert resolve_android_attribute_name(0x0101021B) == "android:allowBackup"
    # Unknown ID should format as res:0x...
    assert resolve_android_attribute_name(0x99999999) == "res:0x99999999"


def test_axml_invalid_magic():
    bad_bytes = b"NOT_AXML_MAGIC_BYTES"
    with pytest.raises(ManifestUnreadableError):
        parse_axml(bad_bytes, ScanLimits())


def test_axml_truncated_file():
    # Only 4 bytes (valid magic, but missing header size and chunks)
    header = struct.pack("<I", 0x00080003)
    with pytest.raises(ManifestUnreadableError):
        parse_axml(header, ScanLimits())
