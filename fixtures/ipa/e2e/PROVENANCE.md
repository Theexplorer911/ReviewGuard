# E2E Fixture Provenance Register

These synthetic IPA fixtures are 100% synthetically generated for ReviewGuard end-to-end tests.
No customer artifacts, proprietary binaries, or third-party code are used.

## Generated Fixtures

### 1. `missing_manifest.ipa`
- **SHA-256**: `e2802131176039796338b51b0073dbef7bb85516fe2d75598c6d59ac990b655e`
- **Structure**:
  - `Payload/SampleApp.app/Info.plist`
- **Expected Behavior**: Valid app bundle, no `PrivacyInfo.xcprivacy`. Scanner detects `privacy_manifest_present = false`. Applicability evaluates to `UNKNOWN` in absence of Mach-O API use evidence. Finding is `INCONCLUSIVE` (not `CONFIRMED`).

### 2. `valid_manifest.ipa`
- **SHA-256**: `389100b1d64f99cda193f3ae70879ab6ecd260c22738a833593cd468bc650aba`
- **Structure**:
  - `Payload/SampleApp.app/Info.plist`
  - `Payload/SampleApp.app/PrivacyInfo.xcprivacy` (valid plist with `NSPrivacyTracking`, `NSPrivacyTrackingDomains`, `NSPrivacyCollectedDataTypes`, `NSPrivacyAccessedAPITypes`)
- **Expected Behavior**: Scanner detects `privacy_manifest_present = true` and parses all target keys. Missing manifest rule `PRIV-IOS-001` does not trigger.

### 3. `malformed_manifest.ipa`
- **SHA-256**: `b6e8b9b0bd70d03ab574ce46b8ca81dc3fbe5b94e1693987706671cdf124be52`
- **Structure**:
  - `Payload/SampleApp.app/Info.plist`
  - `Payload/SampleApp.app/PrivacyInfo.xcprivacy` (corrupted/malformed bytes)
- **Expected Behavior**: Scanner detects `privacy_manifest_present = true`. Plist parsing fails and records a `parse_error` coverage gap. `PRIV-IOS-001` does not report the file as missing.
