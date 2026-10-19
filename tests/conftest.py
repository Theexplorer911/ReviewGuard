"""Pytest configuration and shared fixtures for ReviewGuard."""

import io
import plistlib
import zipfile
import pytest
from reviewguard.domain.models import ScanLimits, ScanOptions


@pytest.fixture
def default_limits() -> ScanLimits:
    return ScanLimits()


@pytest.fixture
def ios_scan_options(default_limits: ScanLimits) -> ScanOptions:
    return ScanOptions(platform="ios", limits=default_limits)


@pytest.fixture
def android_scan_options(default_limits: ScanLimits) -> ScanOptions:
    return ScanOptions(platform="android", limits=default_limits)


@pytest.fixture
def sample_ipa_bytes() -> bytes:
    """Generate a minimal valid synthetic IPA in memory."""
    buf = io.BytesIO()
    info_plist_dict = {
        "CFBundleIdentifier": "com.example.minimal",
        "CFBundleShortVersionString": "1.0.0",
        "CFBundleVersion": "42",
        "MinimumOSVersion": "15.0",
        "NSCameraUsageDescription": "Camera permission is required for taking photos.",
    }
    plist_bytes = plistlib.dumps(info_plist_dict)

    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Payload/SampleApp.app/Info.plist", plist_bytes)
    return buf.getvalue()
