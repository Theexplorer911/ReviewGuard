# Fixture Provenance Register

All test fixtures in this repository are either 100% synthetically generated from source or derived from permissively licensed open-source applications. Under no circumstances are customer artifacts, proprietary application binaries, or confidential binaries permitted.

## Synthetic Fixtures

### iOS (`fixtures/ipa/`)
- `synthetic_minimal.ipa`: Pure synthetic ZIP containing `Payload/MinimalApp.app/Info.plist`. Created for baseline positive unit testing.
- `synthetic_privacy.ipa`: Pure synthetic ZIP containing `Payload/SampleApp.app/Info.plist` and `Payload/SampleApp.app/PrivacyInfo.xcprivacy`.

### Android (`fixtures/apk/`)
- `synthetic_minimal.apk`: Pure synthetic ZIP containing binary encoded `AndroidManifest.xml`. Created for baseline positive unit testing.

### Malicious Fixtures (`tests/malicious/fixtures/`)
- Generated deterministically by `tools/make_malicious_fixtures.py`.
- Includes traversal, ratio bomb, and case collision test cases.
