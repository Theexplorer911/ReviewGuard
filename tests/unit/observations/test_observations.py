"""Unit tests for observation IDs and deterministic UTF-8 truncation."""

import pytest
from reviewguard.scanning.observations.ids import generate_observation_id
from reviewguard.scanning.observations.truncation import truncate_observation_value


def test_observation_id_determinism():
    id1 = generate_observation_id(
        artifact_sha256="abc123sha",
        extractor="ios_info_plist",
        extractor_version="1.0.0",
        kind="bundle_id",
        locator="Info.plist#CFBundleIdentifier",
        source_path="Payload/App.app/Info.plist",
        source_offset=None,
    )
    id2 = generate_observation_id(
        artifact_sha256="abc123sha",
        extractor="ios_info_plist",
        extractor_version="1.0.0",
        kind="bundle_id",
        locator="Info.plist#CFBundleIdentifier",
        source_path="Payload/App.app/Info.plist",
        source_offset=None,
    )
    assert id1 == id2
    assert len(id1) == 64

    # Version change must change ID
    id3 = generate_observation_id(
        artifact_sha256="abc123sha",
        extractor="ios_info_plist",
        extractor_version="1.0.1",
        kind="bundle_id",
        locator="Info.plist#CFBundleIdentifier",
        source_path="Payload/App.app/Info.plist",
        source_offset=None,
    )
    assert id1 != id3


def test_truncation_non_strings():
    assert truncate_observation_value(123, 4096) == (123, False)
    assert truncate_observation_value(True, 4096) == (True, False)
    assert truncate_observation_value(None, 4096) == (None, False)


def test_truncation_utf8_boundary():
    # Multi-byte unicode: Euro symbol '€' is 3 bytes: \xe2\x82\xac
    text = "A" * 10 + "€"
    # Bound to 11 bytes: 'A'*10 is 10 bytes, '€' needs 3 more, so 11 cannot fit '€'
    val, truncated = truncate_observation_value(text, max_bytes=11)
    assert truncated is True
    assert val == "A" * 10
    # Bound to 13 bytes: fits 'A'*10 + '€'
    val2, truncated2 = truncate_observation_value(text, max_bytes=13)
    assert truncated2 is False
    assert val2 == text
