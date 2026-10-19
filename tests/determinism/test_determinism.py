"""Tests for scanner determinism across independent runs."""

import io
import plistlib
import zipfile
import pytest
from reviewguard.domain.models import ScanLimits, ScanOptions
from reviewguard.scanning.archive.reader import SafeArchiveReader
from reviewguard.scanning.extractors.base import ExtractContext
from reviewguard.scanning.extractors.registry import get_extractors_for_platform
from reviewguard.scanning.views.ipa import AppBundleView
from reviewguard.version import scanner_version
from reviewguard.domain.models import ScanResult


def test_ipa_extraction_determinism():
    info = {
        "CFBundleIdentifier": "com.test.determinism",
        "CFBundleShortVersionString": "1.2.3",
        "CFBundleVersion": "100",
        "MinimumOSVersion": "14.0",
        "NSCameraUsageDescription": "Camera is used for scanning barcodes",
    }
    plist_bytes = plistlib.dumps(info)

    def run_pipeline() -> str:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("Payload/DetApp.app/Info.plist", plist_bytes)
        buf.seek(0)

        reader = SafeArchiveReader(buf, ScanLimits())
        view = AppBundleView(reader, ScanLimits())
        ctx = ExtractContext(
            artifact_sha256="0" * 64,
            artifact_kind="ipa",
            limits=ScanLimits(),
            archive_view=view,
        )

        all_obs = []
        all_gaps = []
        all_diags = list(reader.index.diagnostics)

        for ext in get_extractors_for_platform("ios"):
            out = ext.run(view, ctx)
            all_obs.extend(out.observations)
            all_gaps.extend(out.coverage_gaps)
            all_diags.extend(out.diagnostics)

        sorted_obs = tuple(sorted(all_obs, key=lambda o: (o.source_path, o.kind, o.locator, o.id)))
        sorted_gaps = tuple(sorted(all_gaps, key=lambda g: (g.locator, g.reason)))
        sorted_diags = tuple(sorted(all_diags, key=lambda d: (d.code, d.locator or "")))

        res = ScanResult(
            artifact_sha256="0" * 64,
            artifact_kind="ipa",
            scanner_version=scanner_version,
            observations=sorted_obs,
            coverage_gaps=sorted_gaps,
            diagnostics=sorted_diags,
        )
        return res.to_canonical_json()

    out1 = run_pipeline()
    out2 = run_pipeline()
    assert out1 == out2
    assert isinstance(out1, str)
    assert out1.endswith("\n")
