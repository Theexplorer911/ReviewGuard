"""Golden snapshot tests for iOS and Android extractors."""

import io
import plistlib
import zipfile
import pytest
from reviewguard.domain.models import ScanLimits
from reviewguard.scanning.archive.reader import SafeArchiveReader
from reviewguard.scanning.extractors.base import ExtractContext
from reviewguard.scanning.extractors.ios import (
    IosBundleStructureExtractor,
    IosInfoPlistExtractor,
    IosPrivacyManifestExtractor,
    IosCodeSignaturePresenceExtractor,
)
from reviewguard.scanning.views.ipa import AppBundleView


def test_golden_ios_extractors(sample_ipa_bytes: bytes):
    reader = SafeArchiveReader(io.BytesIO(sample_ipa_bytes), ScanLimits())
    view = AppBundleView(reader, ScanLimits())
    ctx = ExtractContext(
        artifact_sha256="test_sha256_snapshot",
        artifact_kind="ipa",
        limits=ScanLimits(),
        archive_view=view,
    )

    # 1. Structure
    struct_out = IosBundleStructureExtractor().run(view, ctx)
    assert len(struct_out.observations) >= 2
    kinds = [o.kind for o in struct_out.observations]
    assert "bundle_name" in kinds
    assert "app_entry_count" in kinds

    # 2. Info.plist
    info_out = IosInfoPlistExtractor().run(view, ctx)
    info_kinds = {o.kind: o.value for o in info_out.observations}
    assert info_kinds.get("CFBundleIdentifier") == "com.example.minimal"
    assert info_kinds.get("CFBundleShortVersionString") == "1.0.0"
    assert info_kinds.get("CFBundleVersion") == "42"
    assert info_kinds.get("MinimumOSVersion") == "15.0"
    assert "NSCameraUsageDescription" in info_kinds

    # 3. Code signature & fixed gaps
    sig_out = IosCodeSignaturePresenceExtractor().run(view, ctx)
    gap_locators = [g.locator for g in sig_out.coverage_gaps]
    assert "embedded.mobileprovision#Entitlements" in gap_locators

    # 4. Privacy manifest absence on minimal fixture
    priv_out = IosPrivacyManifestExtractor().run(view, ctx)
    assert len(priv_out.observations) == 1
    assert priv_out.observations[0].kind == "privacy_manifest_present"
    assert priv_out.observations[0].value is False
    assert priv_out.observations[0].locator == "PrivacyInfo.xcprivacy"
