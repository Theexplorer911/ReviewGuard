"""Unit tests for safe plist parser."""

import plistlib
import pytest
from reviewguard.domain.gaps import PLIST_TOO_DEEP, XXE_REJECTED
from reviewguard.scanning.plist.safe_plist import parse_safe_plist


def test_safe_plist_xml_and_binary_equivalence():
    sample_data = {
        "CFBundleIdentifier": "com.example.test",
        "CFBundleVersion": "1.0.0",
        "SubDict": {"key": "val"},
        "List": [1, 2, 3],
    }
    xml_bytes = plistlib.dumps(sample_data, fmt=plistlib.FMT_XML)
    bin_bytes = plistlib.dumps(sample_data, fmt=plistlib.FMT_BINARY)

    parsed_xml, gap_xml = parse_safe_plist(xml_bytes, max_depth=32)
    parsed_bin, gap_bin = parse_safe_plist(bin_bytes, max_depth=32)

    assert gap_xml is None
    assert gap_bin is None
    assert parsed_xml == parsed_bin
    assert parsed_xml["CFBundleIdentifier"] == "com.example.test"


def test_safe_plist_xxe_rejection():
    evil_xml = b"""<?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE plist [
    <!ENTITY xxe SYSTEM "file:///etc/passwd">
    ]>
    <plist version="1.0">
    <dict>
        <key>Test</key>
        <string>&xxe;</string>
    </dict>
    </plist>
    """
    parsed, gap = parse_safe_plist(evil_xml, max_depth=32)
    assert parsed is None
    assert gap == XXE_REJECTED


def test_safe_plist_depth_limit():
    nested: dict = {"key": "val"}
    for _ in range(35):
        nested = {"level": nested}
    deep_bytes = plistlib.dumps(nested)

    parsed, gap = parse_safe_plist(deep_bytes, max_depth=32)
    assert parsed is None
    assert gap == PLIST_TOO_DEEP
