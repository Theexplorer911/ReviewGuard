"""Unit tests for domain models and canonical JSON serialization."""

import pytest
from reviewguard.domain.canonical import to_canonical_json
from reviewguard.domain.models import (
    Diagnostic,
    Observation,
    CoverageGap,
    ScanLimits,
    ScanOptions,
    ScanResult,
)


def test_scan_limits_immutable():
    limits = ScanLimits()
    with pytest.raises(Exception):
        limits.max_entries = 50  # type: ignore


def test_canonical_json_sorting_and_formatting():
    data = {
        "z": 1,
        "a": "hello",
        "m": {"sub_b": True, "sub_a": None},
    }
    canonical = to_canonical_json(data)
    expected = '{"a":"hello","m":{"sub_a":null,"sub_b":true},"z":1}\n'
    assert canonical == expected


def test_canonical_json_rejects_floats():
    data = {"score": 3.14}
    with pytest.raises(ValueError, match="Float values are strictly forbidden"):
        to_canonical_json(data)


def test_scan_result_immutability():
    obs = Observation(
        id="test_id",
        kind="test_kind",
        locator="Info.plist#CFBundleIdentifier",
        value="com.example.app",
        value_truncated=False,
        source_path="Payload/App.app/Info.plist",
        source_offset=None,
        extractor="ios_info_plist",
        extractor_version="1.0.0",
    )
    result = ScanResult(
        artifact_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        artifact_kind="ipa",
        scanner_version="0.1.0",
        observations=(obs,),
        coverage_gaps=(),
        diagnostics=(),
    )
    assert len(result.observations) == 1
    with pytest.raises(Exception):
        result.artifact_kind = "apk"  # type: ignore
