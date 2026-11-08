# Android E2E Fixture Provenance Register

These synthetic APK fixtures are 100% synthetically generated for ReviewGuard end-to-end and scanner tests.
No customer artifacts, proprietary binaries, or third-party code are used.

## Generated Fixtures

### 1. `minimal_valid.apk`
- **SHA-256**: `9785bfc21adf6388e530b783381e4ebf89e743c89bf1b36b8cce2a6eeaf4cbe8`
- **Structure**:
  - `AndroidManifest.xml` (valid binary AXML: package `com.reviewguard.e2e.sample`, SDK 24-34, `MainActivity` exported)
  - `classes.dex`
- **Expected Behavior**: Valid Android package. All 5 extractors succeed, extracting package, versions, SDK targets, activity component, and deferred gaps (`apk_signature_unverified`, `dex_parsing_deferred`, etc.).

### 2. `complex_valid.apk`
- **SHA-256**: `b273eea5978c9acf526ba70b54ec52ea4a619f56c5f364acc7ab86a633604882`
- **Structure**:
  - `AndroidManifest.xml` (valid binary AXML: package `com.reviewguard.e2e.complex`, SDK 26-34, permissions `INTERNET` and `ACCESS_NETWORK_STATE`, queries, `MainActivity` exported, `SyncService` unexported)
  - `classes.dex`
  - `res/values/strings.xml`
- **Expected Behavior**: Valid Android package with permissions, queries, and multiple components. Extracts permission and component observations.

### 3. `missing_manifest.apk`
- **SHA-256**: `9523335e71d11de0e09e8a0986420e1f6dffca265dc08723233d0934bf04b140`
- **Structure**:
  - `classes.dex`
  - `res/values/strings.xml`
- **Expected Behavior**: Readable ZIP archive lacking root `AndroidManifest.xml`. Scanner intake and view raise `NoManifestError` (code `E_NO_MANIFEST`, exit code 22).

### 4. `malformed_manifest.apk`
- **SHA-256**: `9274b8c26d82c3bd09bdbd0b0935cee4fed76368865006c2e3335f0b23b6275b`
- **Structure**:
  - `AndroidManifest.xml` (corrupt bytes lacking valid AXML magic/header)
  - `classes.dex`
- **Expected Behavior**: Readable ZIP archive whose manifest cannot be parsed by `parse_axml`. Scanner raises `ManifestUnreadableError` (code `E_MANIFEST_UNREADABLE`, exit code 23).

### 5. `corrupt_archive.apk`
- **SHA-256**: `96af7b0239d9a555e053c9a294a953c4bb271d0966c66c084f80470d842640fd`
- **Structure**: Truncated ZIP data (first 64 bytes of ZIP archive).
- **Expected Behavior**: Archive intake fails with `CorruptArtifactError` (`CorruptError`, code `E_CORRUPT`, exit code 14).
