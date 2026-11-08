"""Unit tests for IosPrivacyManifestExtractor presence evidence contract."""

import plistlib
import pytest
from reviewguard.domain.gaps import ENCRYPTED_ENTRY, PARSE_ERROR, XXE_REJECTED
from reviewguard.domain.models import ScanLimits
from reviewguard.scanning.extractors.base import ExtractContext
from reviewguard.scanning.extractors.ios.privacy_manifest import IosPrivacyManifestExtractor


class DummyView:
    def __init__(
        self,
        files: dict[str, bytes] | None = None,
        scope_prefix: str = "Payload/App.app",
        reader_gaps: list[tuple[str, str]] | None = None,
        read_gaps: dict[str, str] | None = None,
    ):
        self._files = files or {}
        self.scope_prefix = scope_prefix
        self._reader_gaps = reader_gaps or []
        self._read_gaps = read_gaps or {}

        class DummyReader:
            def __init__(self, gaps):
                self.gaps = gaps

        self.reader = DummyReader(self._reader_gaps)

    def exists(self, rel_path: str) -> bool:
        return rel_path in self._files

    def read_bytes(self, rel_path: str):
        if rel_path in self._read_gaps:
            return None, self._read_gaps[rel_path]
        if rel_path in self._files:
            return self._files[rel_path], None
        return None, "not_found"

    def list_dir(self, rel_prefix: str = ""):
        return list(self._files.keys())

    def get_diagnostics(self):
        return []

    def get_entry_gap(self, rel_path: str):
        target = f"{self.scope_prefix}/{rel_path.strip('/')}"
        for path, reason in self._reader_gaps:
            if path in (target, rel_path, self.scope_prefix):
                return reason
        return None


@pytest.fixture
def ctx():
    return ExtractContext(
        artifact_sha256="test_sha256_dummy",
        artifact_kind="ipa",
        limits=ScanLimits(),
    )


class TestIosPrivacyManifestExtractor:
    def test_manifest_present_and_valid(self, ctx):
        manifest_data = {
            "NSPrivacyTracking": False,
            "NSPrivacyTrackingDomains": ["example.com"],
            "NSPrivacyCollectedDataTypes": [],
            "NSPrivacyAccessedAPITypes": [
                {
                    "NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults",
                    "NSPrivacyAccessedAPITypeReasons": ["CA92.1"],
                }
            ],
        }
        view = DummyView(files={"PrivacyInfo.xcprivacy": plistlib.dumps(manifest_data)})
        ext = IosPrivacyManifestExtractor()
        out = ext.run(view, ctx)

        assert len(out.coverage_gaps) == 0
        kinds = {o.kind: o.value for o in out.observations}
        assert kinds.get("privacy_manifest_present") is True

        present_obs = next(o for o in out.observations if o.kind == "privacy_manifest_present")
        assert present_obs.locator == "PrivacyInfo.xcprivacy"
        assert present_obs.source_path == "Payload/App.app/PrivacyInfo.xcprivacy"
        assert present_obs.extractor == "ios_privacy_manifest"
        assert present_obs.extractor_version == "1.0.0"

        assert kinds.get("NSPrivacyTracking") is False
        assert "NSPrivacyTrackingDomains" in kinds
        assert "NSPrivacyAccessedAPITypes" in kinds

    def test_manifest_absent_scope_complete(self, ctx):
        view = DummyView(files={})
        ext = IosPrivacyManifestExtractor()
        out = ext.run(view, ctx)

        assert len(out.coverage_gaps) == 0
        assert len(out.observations) == 1
        obs = out.observations[0]
        assert obs.kind == "privacy_manifest_present"
        assert obs.value is False
        assert obs.locator == "PrivacyInfo.xcprivacy"
        assert obs.source_path == "Payload/App.app/PrivacyInfo.xcprivacy"
        assert obs.extractor == "ios_privacy_manifest"
        assert obs.extractor_version == "1.0.0"

    def test_manifest_absent_scope_incomplete_via_reader_gaps(self, ctx):
        # Entry gap recorded for PrivacyInfo.xcprivacy in archive reader
        view = DummyView(
            files={},
            reader_gaps=[("Payload/App.app/PrivacyInfo.xcprivacy", ENCRYPTED_ENTRY)],
        )
        ext = IosPrivacyManifestExtractor()
        out = ext.run(view, ctx)

        # Must preserve the coverage gap and NOT fabricate an absence observation
        assert len(out.observations) == 0
        assert len(out.coverage_gaps) == 1
        assert out.coverage_gaps[0].locator == "PrivacyInfo.xcprivacy"
        assert out.coverage_gaps[0].reason == ENCRYPTED_ENTRY

    def test_manifest_absent_scope_incomplete_via_read_bytes_gap(self, ctx):
        view = DummyView(
            files={},
            read_gaps={"PrivacyInfo.xcprivacy": "size_limit"},
        )
        ext = IosPrivacyManifestExtractor()
        out = ext.run(view, ctx)

        assert len(out.observations) == 0
        assert len(out.coverage_gaps) == 1
        assert out.coverage_gaps[0].locator == "PrivacyInfo.xcprivacy"
        assert out.coverage_gaps[0].reason == "size_limit"

    def test_manifest_present_parse_failure_malformed(self, ctx):
        # Malformed raw bytes
        view = DummyView(files={"PrivacyInfo.xcprivacy": b"not a valid plist content"})
        ext = IosPrivacyManifestExtractor()
        out = ext.run(view, ctx)

        # Presence must be retained
        present_obs = [o for o in out.observations if o.kind == "privacy_manifest_present"]
        assert len(present_obs) == 1
        assert present_obs[0].value is True
        assert present_obs[0].locator == "PrivacyInfo.xcprivacy"

        # Coverage gap for parse_error must be emitted
        assert len(out.coverage_gaps) == 1
        assert out.coverage_gaps[0].locator == "PrivacyInfo.xcprivacy"
        assert out.coverage_gaps[0].reason == PARSE_ERROR

    def test_manifest_present_xxe_rejection(self, ctx):
        xxe_plist = b"""<?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist [
        <!ENTITY xxe SYSTEM "file:///etc/passwd">
        ]>
        <plist version="1.0">
        <dict><key>NSPrivacyTracking</key><string>&xxe;</string></dict>
        </plist>"""
        view = DummyView(files={"PrivacyInfo.xcprivacy": xxe_plist})
        ext = IosPrivacyManifestExtractor()
        out = ext.run(view, ctx)

        present_obs = [o for o in out.observations if o.kind == "privacy_manifest_present"]
        assert len(present_obs) == 1
        assert present_obs[0].value is True

        assert len(out.coverage_gaps) == 1
        assert out.coverage_gaps[0].locator == "PrivacyInfo.xcprivacy"
        assert out.coverage_gaps[0].reason == XXE_REJECTED

    def test_manifest_present_non_dict_plist(self, ctx):
        view = DummyView(files={"PrivacyInfo.xcprivacy": plistlib.dumps("just a string")})
        ext = IosPrivacyManifestExtractor()
        out = ext.run(view, ctx)

        present_obs = [o for o in out.observations if o.kind == "privacy_manifest_present"]
        assert len(present_obs) == 1
        assert present_obs[0].value is True

        assert len(out.coverage_gaps) == 1
        assert out.coverage_gaps[0].locator == "PrivacyInfo.xcprivacy"
        assert out.coverage_gaps[0].reason == PARSE_ERROR
