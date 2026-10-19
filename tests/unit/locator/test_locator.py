"""Unit tests for locator grammar, parsing, and serialization."""

import pytest
from reviewguard.scanning.locator.grammar import parse_locator, build_locator
from reviewguard.scanning.locator.pattern import validate_locator_string


@pytest.mark.parametrize(
    "loc_str",
    [
        "Info.plist#CFBundleURLTypes/0/CFBundleURLSchemes/0",
        "Info.plist#NSCameraUsageDescription",
        "AndroidManifest.xml#manifest/uses-permission=android.permission.CAMERA",
        "AndroidManifest.xml#application@android:allowBackup",
    ],
)
def test_locator_roundtrip(loc_str: str):
    assert validate_locator_string(loc_str) is True
    parsed = parse_locator(loc_str)
    serialized = build_locator(
        source_path=parsed.source_path,
        content_segments=parsed.content_segments,
        attribute=parsed.attribute,
    )
    assert serialized == loc_str


def test_locator_invalid_characters():
    assert validate_locator_string("invalid spaces in locator") is False
    assert validate_locator_string("invalid$chars") is False
    with pytest.raises(ValueError):
        parse_locator("bad$locator")
