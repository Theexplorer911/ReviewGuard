"""Deterministic fixture generator for ReviewGuard E2E tests."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path
import plistlib
import zipfile


def make_deterministic_zip(entries: dict[str, bytes]) -> bytes:
    """Create a byte-identical ZIP archive regardless of environment."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(entries.keys()):
            zinfo = zipfile.ZipInfo(filename=name, date_time=(2026, 1, 1, 0, 0, 0))
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.external_attr = 0o644 << 16
            zf.writestr(zinfo, entries[name])
    return buf.getvalue()


def generate_e2e_fixtures(output_dir: Path) -> dict[str, str]:
    """Generate the three E2E synthetic IPA fixtures and return mapping of filename to sha256."""
    output_dir.mkdir(parents=True, exist_ok=True)

    info_plist_bytes = plistlib.dumps({
        "CFBundleIdentifier": "com.reviewguard.e2e.sample",
        "CFBundleName": "ReviewGuardE2ESample",
        "CFBundleShortVersionString": "1.0.0",
        "CFBundleVersion": "1",
        "MinimumOSVersion": "15.0",
    })

    valid_privacy_plist_bytes = plistlib.dumps({
        "NSPrivacyTracking": False,
        "NSPrivacyTrackingDomains": [],
        "NSPrivacyCollectedDataTypes": [],
        "NSPrivacyAccessedAPITypes": [],
    })

    malformed_privacy_bytes = b"CORRUPTED_NOT_VALID_PLIST_DATA_<!@#$%^&*>"

    # 1. missing_manifest.ipa
    missing_zip = make_deterministic_zip({
        "Payload/SampleApp.app/Info.plist": info_plist_bytes,
    })
    missing_path = output_dir / "missing_manifest.ipa"
    missing_path.write_bytes(missing_zip)

    # 2. valid_manifest.ipa
    valid_zip = make_deterministic_zip({
        "Payload/SampleApp.app/Info.plist": info_plist_bytes,
        "Payload/SampleApp.app/PrivacyInfo.xcprivacy": valid_privacy_plist_bytes,
    })
    valid_path = output_dir / "valid_manifest.ipa"
    valid_path.write_bytes(valid_zip)

    # 3. malformed_manifest.ipa
    malformed_zip = make_deterministic_zip({
        "Payload/SampleApp.app/Info.plist": info_plist_bytes,
        "Payload/SampleApp.app/PrivacyInfo.xcprivacy": malformed_privacy_bytes,
    })
    malformed_path = output_dir / "malformed_manifest.ipa"
    malformed_path.write_bytes(malformed_zip)

    digests = {
        "missing_manifest.ipa": hashlib.sha256(missing_zip).hexdigest(),
        "valid_manifest.ipa": hashlib.sha256(valid_zip).hexdigest(),
        "malformed_manifest.ipa": hashlib.sha256(malformed_zip).hexdigest(),
    }

    # Write PROVENANCE.md
    provenance_content = f"""# E2E Fixture Provenance Register

These synthetic IPA fixtures are 100% synthetically generated for ReviewGuard end-to-end tests.
No customer artifacts, proprietary binaries, or third-party code are used.

## Generated Fixtures

### 1. `missing_manifest.ipa`
- **SHA-256**: `{digests['missing_manifest.ipa']}`
- **Structure**:
  - `Payload/SampleApp.app/Info.plist`
- **Expected Behavior**: Valid app bundle, no `PrivacyInfo.xcprivacy`. Scanner detects `privacy_manifest_present = false`. Applicability evaluates to `UNKNOWN` in absence of Mach-O API use evidence. Finding is `INCONCLUSIVE` (not `CONFIRMED`).

### 2. `valid_manifest.ipa`
- **SHA-256**: `{digests['valid_manifest.ipa']}`
- **Structure**:
  - `Payload/SampleApp.app/Info.plist`
  - `Payload/SampleApp.app/PrivacyInfo.xcprivacy` (valid plist with `NSPrivacyTracking`, `NSPrivacyTrackingDomains`, `NSPrivacyCollectedDataTypes`, `NSPrivacyAccessedAPITypes`)
- **Expected Behavior**: Scanner detects `privacy_manifest_present = true` and parses all target keys. Missing manifest rule `PRIV-IOS-001` does not trigger.

### 3. `malformed_manifest.ipa`
- **SHA-256**: `{digests['malformed_manifest.ipa']}`
- **Structure**:
  - `Payload/SampleApp.app/Info.plist`
  - `Payload/SampleApp.app/PrivacyInfo.xcprivacy` (corrupted/malformed bytes)
- **Expected Behavior**: Scanner detects `privacy_manifest_present = true`. Plist parsing fails and records a `parse_error` coverage gap. `PRIV-IOS-001` does not report the file as missing.
"""
    (output_dir / "PROVENANCE.md").write_text(provenance_content, encoding="utf-8")

    return digests


if __name__ == "__main__":
    out = Path("fixtures/ipa/e2e")
    hashes = generate_e2e_fixtures(out)
    for k, v in hashes.items():
        print(f"{k}: {v}")
