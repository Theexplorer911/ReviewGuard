# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Unreleased

### Added
- **Core Architecture & Canonical Domain Models**
  - Canonical domain schemas using Pydantic v2 (`src/reviewguard/domain/models.py`, `canonical.py`) for artifacts, scans, technical observations, findings, remediation plans, and compliance reports.
  - Granular error hierarchies (`domain/errors.py`) and explicit gap tracking models (`domain/gaps.py`).
  - Strict unidirectional data pipeline ensuring untrusted artifacts never bypass validation or sandboxing.

- **Hardened Archive Ingestion & Intake Validation**
  - Streaming archive reader (`src/reviewguard/scanning/archive/reader.py`) with defense-in-depth against malicious files:
    - Path traversal defense preventing Zip-Slip attacks (disallows relative directory traversal `../`, root escapes, and backslash paths).
    - Resource exhaustion & decompression bomb mitigation (enforces maximum uncompressed sizes, compression ratio thresholds, and entry count limits).
    - Entry normalization rejecting duplicate entries and case-collision attacks.
  - Intake verification engine (`scanning/intake/`) computing cryptographic SHA-256 hashes, size boundary validation, and magic-byte artifact type identification (`ipa`, `apk`).
  - Read-only abstracted artifact views for iOS IPA bundles and Android APK packages (`scanning/views/`).

- **Safe Binary & Manifest Parsers**
  - Pure-Python binary XML decoder (`src/reviewguard/scanning/axml/`) capable of safely parsing Android binary XML manifests (`AndroidManifest.xml`) with bounds checking, resource ID mapping, and string pool parsing.
  - Resilient Apple plist parser (`scanning/plist/safe_plist.py`) supporting both XML and binary plist formats with strict parsing limits.
  - Formal evidence locator grammar and parser (`scanning/locator/`) enabling deterministic addressing of manifest nodes, keys, and file offsets.
  - Process isolation and sandboxing infrastructure (`scanning/worker/`) with platform-specific execution controls (Windows AppContainer / Job Objects, Linux namespaces/seccomp, macOS sandbox-exec).

- **Technical Fact Extractors**
  - iOS Extractors (`scanning/extractors/ios/`):
    - `bundle_structure.py`: Validates app bundle layout, nested bundles, and frameworks.
    - `info_plist.py`: Extracts declared permissions, capabilities, and bundle metadata.
    - `privacy_manifest.py`: Deep inspection of `PrivacyInfo.xcprivacy`, extracting declared API types, reasons, tracking domains, and tracking purpose declarations.
    - `embedded_components.py` & `code_signature.py`: Identifies embedded frameworks, provisioning profiles, and code signature metadata.
  - Android Extractors (`scanning/extractors/android/`):
    - `structure.py`: Validates APK bundle structure.
    - `manifest_core.py`: Extracts package name, SDK versions (`minSdkVersion`, `targetSdkVersion`), and application flags.
    - `manifest_permissions.py`: Extracts declared and requested Android permissions.
    - `manifest_components.py`: Inspects activities, services, receivers, and providers, tracking `exported` status and intent filters.
    - `manifest_queries.py`: Analyzes `<queries>` declarations for package visibility compliance.

- **Declarative Deterministic Policy Engine & Authoritative Catalogs**
  - Centralized, versioned reference catalogs (`src/reviewguard/resources/policies/catalogs/`):
    - `catalogs/ios/required_reasons.yaml`: Authoritative Apple Required Reason API categories (`NSPrivacyAccessedAPICategoryUserDefaults`, `FileTimestamp`, `SystemBootTime`, `DiskSpace`, `ActiveKeyboards`) and reason codes (`CA92.1`, `35F9.1`, `E174.1`, etc.).
    - `catalogs/ios/privacy_manifest.yaml`: Specifications for `NSPrivacyTracking`, `NSPrivacyTrackingDomains`, and `NSPrivacyCollectedDataTypes`.
    - `catalogs/ios/guidelines.yaml`: App Store Review Guidelines (§5.1 Privacy, §2.5 Software Requirements).
    - `catalogs/android/permissions.yaml`: Android Dangerous Permissions registry (`CAMERA`, `ACCESS_FINE_LOCATION`, `READ_CONTACTS`, etc.) with protection levels and justification requirements.
    - `catalogs/android/target_sdk.yaml`: Google Play target API level requirements schedule (`TARGET_SDK_2024`).
  - Polymorphic catalog domain models (`src/reviewguard/policy/catalog.py`):
    - `BaseCatalogEntry` containing shared citation fields, authority, and documentation URLs.
    - Specialized models: `ApiReasonCatalogEntry`, `PermissionCatalogEntry`, `TargetSdkCatalogEntry`, `GuidelineCatalogEntry`, and `CatalogEntry` discriminated union.
    - Immutable `Catalog` container supporting stable entry lookups.
  - Structured catalog reference syntax (`src/reviewguard/policy/rule.py`):
    - `CatalogReference` and `CatalogSourceReference` for structured rule-to-catalog linking.
    - `catalog_ref` on `Rule` and `PolicyBundle` supporting versioned collections of rules and catalogs.
  - Load-time resolution and cryptographic digest verification (`src/reviewguard/policy/loader.py`):
    - Resolves catalog references, automatically populates policy citations, and expands `catalog_source` fields into rule condition values (keeping `engine.py` 100% pure and agnostic).
    - Enforces SHA-256 integrity verification (`catalogs_digest` and `rules_digest`) declared in `bundle.yaml`.
    - Typed catalog error hierarchy (`CatalogNotFoundError`, `CatalogEntryNotFoundError`, `CatalogReferenceError`, `CatalogDigestMismatchError`).
  - Deterministic condition evaluator (`src/reviewguard/policy/conditions.py`) supporting logical combinators (`all_of`, `any_of`, `none_of`) and predicates (`equals`, `contains`, `exists`, `in`, `matches`, `greater_than`, `starts_with`, `subset_of`).
  - Platform and artifact applicability matcher (`policy/applicability.py`).
  - Foundational compliance policies:
    - `PRIV-IOS-001`: Detects missing or empty iOS `PrivacyInfo.xcprivacy` manifests.
    - `PRIV-IOS-002`: Identifies undeclared Apple Required Reason APIs (e.g., `NSPrivacyAccessedAPITypeUserDefaults`, `FileTimestamp`, `SystemBootTime`).
    - `PRIV-AND-001`: Flags exported Android components lacking required permission protections.

- **Findings Synthesis & Deterministic Remediation**
  - Findings builder engine (`src/reviewguard/findings/builder.py`) mapping policy evaluation results and technical observations directly to platform review guidelines.
  - Catalog provenance retention: preserves `catalog_ref` on `PolicyEvidence` and `Finding` models (`src/reviewguard/findings/models.py`) for frontend dashboard inspection.
  - Deterministic finding fingerprinting (`findings/fingerprint.py`) using SHA-256 digests over rule ID, target locator, and observation identity to guarantee reproducible IDs across scans.
  - Remediation engine (`findings/remediation.py`) generating actionable fix guidance, code diffs, and structured plist patch candidates.
  - Standardized severity levels (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`), confidence scores, and aggregate counters (`FindingCounts`).

- **Compliance Reporting, Diffing & Multi-Format Exporters**
  - Report assembler (`src/reviewguard/reporting/assembler.py`) generating canonical `ComplianceReport` models with SHA-256 cryptographic integrity hashes.
  - Tamper verification and serialization (`reporting/serialization.py`) supporting canonical JSON import/export and integrity validation.
  - Cross-scan diff engine (`reporting/diff.py`) identifying introduced, persistent, and resolved findings between successive scans.
  - Multi-target report exporters (`reporting/exporters/`):
    - Canonical JSON exporter (`json_exporter.py`).
    - Rich terminal console exporter with formatted tables and color-coded severities (`terminal_exporter.py`).
    - GitHub-flavored Markdown exporter with severity badges and collapsible technical evidence tables (`markdown_exporter.py`).
    - Standalone interactive HTML exporter with responsive styling and zero external runtime dependencies (`html_exporter.py`).
    - Visual status badge exporter (`image_exporter.py`).

- **Deterministic Evaluation Harness & Benchmarks**
  - Zero-LLM ground-truth evaluation runner (`src/reviewguard/evaluation/`) testing production scanners against curated suites.
  - Precision, recall, F1, and false-positive rate metric calculators (`evaluation/models.py`).
  - Evaluation datasets (`evaluation/datasets/ios_privacy_v1.yaml`) and synthetic fixtures (`fixtures/ipa/synthetic_minimal.ipa`).
  - Malicious fixture generation tool (`tools/make_malicious_fixtures.py`) creating test archives for traversal, ratio bombs, and duplicate entries.

- **Local-First Web Dashboard (Frontend)**
  - Local single-page application dashboard (`frontend/index.html`, `frontend/app.js`, `frontend/styles.css`).
  - Dark-mode, glassmorphic UI design system with real-time scan stage progress indicators, findings breakdown, and technical evidence inspectors.
  - Frontend build and typing configuration (`frontend/package.json`, `frontend/tsconfig.json`, `frontend/vite.config.ts`).

- **Documentation & Specifications Suite**
  - Product specifications: Comprehensive Product Requirements Document (`docs/product/prd.md`).
  - Architecture specifications: `docs/architecture/system-design.md`, `component-boundaries.md`, and `data-flow.md`.
  - Policy specifications: Comprehensive Policy Engine & Authoritative Catalogs Technical Specification (`docs/policy/technical-specification.md`), `evidence-sourcing.md`, and updated `rule-lifecycle.md`.
  - Security specifications: `docs/security/threat-model.md` and `privacy-model.md` outlining zero-egress, local-first air-gap guarantees.
  - Development and operations guides: `docs/development/setup.md`, `testing.md`, `repository-assessment.md`, `docs/operations/release-process.md`, and `troubleshooting.md`.

- **Comprehensive Automated Test Suite**
  - 276 passing tests across unit, contract, integration, property, golden snapshot, determinism, and security categories:
    - Authoritative catalog unit tests (`tests/unit/policy/test_catalog.py`) validating base schemas, polymorphic entries, and constraints.
    - Bundle loader and reference resolution tests (`tests/unit/policy/test_loader.py`) verifying catalog loading, source extraction, and SHA-256 digest checks.
    - Contract validation tests (`tests/contract/`) for rule schemas, finding contracts, and eval specifications.
    - Security tests (`tests/malicious/`, `tests/sandbox/`) validating Zip-Slip rejection, decompression bomb limits, sandboxing, and fail-closed isolation.
    - Property-based testing (`tests/property/`) using Hypothesis for locator roundtrips and path normalization.
    - Determinism tests (`tests/determinism/`) confirming identical scan outputs across repeated runs.
    - Unit tests for archive reading, AXML decoding, Plist parsing, policy evaluation, findings generation, reporting diffs, and exporters.

### Changed
  **Corrected PRIV-IOS-001 Applicability Semantics**
  - Decoupled technical observation of missing privacy manifest from policy violation confirmation.
  - Added typed `Applicability` enum (`APPLICABLE`, `NOT_APPLICABLE`, `UNKNOWN`) and `ApplicabilitySpec` schema (`mode`, `prerequisite_logic`, `evidence_kinds`, `target_scope`) to `Rule` model.
  - Introduced explicit prerequisite logic (`any_of` alternative vs `all_of` cumulative) ensuring deterministic, auditable prerequisite evaluation.
  - Added target scope awareness (`_matches_scope`), ensuring evidence from embedded frameworks cannot satisfy app-root manifest applicability requirements.
  - Implemented `evaluate_applicability()` in `reviewguard.policy.applicability` evaluating explicit typed prerequisites (`required_reason_api_used`, `tracking_sdk_present`, `designated_sdk_present`).
  - Preserved `UNKNOWN` applicability (never defaulting to `NOT_APPLICABLE` or confirmed violation) when required evidence is unavailable or relevant coverage gaps exist.
  - Updated findings builder (`reviewguard.findings.builder`) so that missing manifests with unproven applicability yield `FindingStatus.INCONCLUSIVE`, requiring verified applicability evidence for `CONFIRMED`.
  - Ensured manifest present with plist parse errors retains presence and does not report a missing-manifest violation.
  - Expanded unit and integration test suites: added INT-01 through INT-07 in `tests/integration/test_priv_ios_001_applicability_integration.py`, Phase 8.1 applicability tests, Phase 8.2 rule outcome tests, Phase 8.3 findings classification tests, and Phase 8.4 schema validation tests.
  - **Audited and Hardened PRIV-IOS-001 Applicability Prerequisites**:
    - Performed source-backed audit against authoritative Apple documentation (Required Reason API, Third-party SDK requirements, Privacy Manifest files, `NSPrivacyTracking`).
    - Configured explicit `target_scope: "app_root"` on `PRIV-IOS-001.yaml` and re-anchored bundle SHA-256 digest (`sha256:9880d1722b1ed75aa60de8d03a2336df5fb5c553eb33d5a3d8c65aeb34fd8945`).
    - Hardened `_matches_scope` in `reviewguard.policy.applicability` to strictly isolate app-root locators from embedded framework and plug-in locators (`Frameworks/`, `PlugIns/`).
    - Verified three-state prerequisite logic across alternative (`any_of`) and cumulative (`all_of`) configurations with relevant/irrelevant coverage gap boundaries.
    - Verified that unknown applicability never promotes to confirmed findings and that technical and policy uncertainties remain cleanly distinguishable throughout findings synthesis and report assembly.
    - Added dedicated Test Groups A, B, C, D, and E canonical test suites across `tests/unit/policy/test_applicability.py`, `test_loader.py`, and `tests/unit/findings/test_builder.py`.
    - Added dedicated Section 9 integration suite `TestPrivIos001Section9AuditIntegration` with INT-01 through INT-07 covering end-to-end evidence passing, scope isolation, tracking semantics, prerequisite logic, findings mapping, coverage gap isolation, and determinism.
    - Project validation passes with 302 unit/integration/contract/property/determinism tests passing and 0 broken import contracts across 6 layers.
  - **Final Applicability Verification & Scope Realignment for PRIV-IOS-001**:
    - Disentangled app-root manifest obligations from SDK-scoped obligations: removed `designated_sdk_present` (which establishes an SDK-level manifest requirement in `Frameworks/<SDK>.framework/PrivacyInfo.xcprivacy`) and `tracking_sdk_present` (which represents unverified SDK presence rather than proven tracking data collection under Apple Guidelines § 5.1.2) from `PRIV-IOS-001.yaml`.
    - Consolidated `PRIV-IOS-001.yaml` applicability prerequisites strictly to `required_reason_api_used`, ensuring every configured `any_of` prerequisite independently establishes the same obligation for `target_scope: "app_root"`.
    - Recomputed canonical bundle rules SHA-256 digest (`sha256:c3a8dac261f6e2dac17967a28246bcca047b9c0741b156d8388a6d98865d6fbe`) in `bundle.yaml`.
    - Added regression tests in `test_applicability.py` and updated INT-03 in `test_priv_ios_001_applicability_integration.py` proving that tracking SDK presence alone cannot establish `PRIV-IOS-001` applicability and that designated SDK presence under `Frameworks/` preserves `UNKNOWN` for app-root rules.
  - **Implemented Artifact-Backed E2E Testing for iOS Privacy Manifest Pipeline**:
    - Created deterministic synthetic IPA generator (`tools/make_e2e_fixtures.py`) producing byte-reproducible archives under `fixtures/ipa/e2e/`:
      - `missing_manifest.ipa`: App bundle with valid `Info.plist` and missing `PrivacyInfo.xcprivacy`.
      - `valid_manifest.ipa`: App bundle with valid `Info.plist` and well-formed `PrivacyInfo.xcprivacy` declaring `NSPrivacyTracking`, `NSPrivacyTrackingDomains`, `NSPrivacyCollectedDataTypes`, and `NSPrivacyAccessedAPITypes`.
      - `malformed_manifest.ipa`: App bundle with malformed, unparseable plist bytes in `PrivacyInfo.xcprivacy`.
      - Documented archive structure, expected behaviors, and cryptographic SHA-256 digests in `fixtures/ipa/e2e/PROVENANCE.md`.
    - Implemented artifact-backed E2E test suite in `tests/e2e/test_ios_privacy_manifest_pipeline_e2e.py` validating the real end-to-end production path without mocks (`Synthetic IPA -> Scanner -> Policy Bundle -> Policy Evaluation -> Findings Synthesis -> Compliance Report -> Integrity Verification`):
      - `E2E-01` (`test_ios_missing_manifest_produces_inconclusive_report_when_applicability_unknown`): Proves missing manifest is detected as an explicit technical absence (`privacy_manifest_present = false`), rule condition triggers, applicability remains `UNKNOWN`, findings synthesis produces an `INCONCLUSIVE` finding (never confirmed violation), and report passes cryptographic integrity verification.
      - `E2E-02` (`test_ios_valid_manifest_does_not_trigger_missing_manifest_rule`): Proves valid manifest extracts all keys, records no parse gap, does not trigger `PRIV-IOS-001`, and produces 0 missing-manifest findings.
      - `E2E-03` (`test_ios_malformed_present_manifest_preserves_presence_and_parse_gap`): Proves present malformed manifest emits `privacy_manifest_present = true`, records `CoverageGap(reason="parse_error")`, does not report file as missing, and preserves report status `COMPLETED_WITH_GAPS`.
      - `E2E-04` (`test_ios_incomplete_scope_does_not_confirm_manifest_absence`): Proves incomplete scope inspection preserves `UNKNOWN` without fabricating absence.
    - Added full-pipeline determinism verification (`test_e2e_pipeline_determinism`) in `tests/determinism/test_determinism.py` validating identical canonical JSON strings and report integrity hashes across repeated runs.
    - Integrated artifact-backed E2E cases into `evaluation/datasets/ios_privacy_v1.yaml` (`TC-IOS-PRIV-001-E2E-MISSING`, `TC-IOS-PRIV-001-E2E-VALID`, `TC-IOS-PRIV-001-E2E-MALFORMED`), achieving 100% precision, 100% recall, 0 regressions, and passing release gate in `test_eval_contracts.py`.
  - **Implemented Artifact-Backed E2E Testing for Android Manifest Pipeline**:
    - Performed Phase 0 architecture and policy audit (`docs/audits/phase_0_android_e2e_audit.md`) inspecting `PRIV-AND-001` semantics, AXML decoder specifications, failure contracts, and pipeline signatures.
    - Created deterministic synthetic APK fixture generator (`tools/make_android_e2e_fixtures.py`) capable of generating genuine Android Binary XML (AXML) compliant with `parse_axml` without Android SDK/aapt dependencies:
      - `minimal_valid.apk`: Minimal valid APK containing binary AXML (`package="com.reviewguard.e2e.sample"`, `versionCode=100`, `minSdkVersion=24`, `targetSdkVersion=34`, `allowBackup=false`, exported `MainActivity`) and `classes.dex`.
      - `complex_valid.apk`: Valid APK with permissions (`INTERNET`, `ACCESS_NETWORK_STATE`), package visibility queries, exported activity, and unexported service.
      - `missing_manifest.apk`: Valid ZIP package lacking `AndroidManifest.xml`, exercising scanner fail-closed detection (`NoManifestError`, code `E_NO_MANIFEST`, exit code 22).
      - `malformed_manifest.apk`: Valid ZIP containing unparseable binary AXML, exercising decoder fail-closed detection (`ManifestUnreadableError`, code `E_MANIFEST_UNREADABLE`, exit code 23).
      - `corrupt_archive.apk`: Truncated ZIP archive failing archive-level intake (`CorruptArtifactError`, code `E_CORRUPT`, exit code 14).
    - Recorded fixture provenance, structure, and SHA-256 hashes in `tests/fixtures/apk/e2e/manifest.json` and `PROVENANCE.md`.
    - Implemented artifact-backed E2E test suite in `tests/e2e/test_android_manifest_pipeline_e2e.py` validating the real end-to-end production path without mocks (`Synthetic APK -> Scanner -> Policy Bundle -> Policy Evaluation -> Findings Synthesis -> Compliance Report -> Integrity Verification`):
      - `E2E-AND-01` (`test_android_minimal_valid_pipeline`): Verifies disk APK intake, AXML decoding, core manifest extraction, activity component extraction, deferred coverage gaps, clean policy evaluation, report assembly (`COMPLETED_WITH_GAPS`), and cryptographic integrity verification.
      - `E2E-AND-02` (`test_android_complex_valid_pipeline`): Verifies multi-permission and query extraction from valid binary manifest, clean report assembly, and integrity.
      - `E2E-AND-03` (`test_android_missing_manifest_raises_fatal_error`): Validates fail-closed handling on missing manifest (`NoManifestError`).
      - `E2E-AND-04` (`test_android_malformed_manifest_raises_fatal_error`): Validates fail-closed handling on corrupt binary XML (`ManifestUnreadableError`).
      - `E2E-AND-05` (`test_android_corrupt_archive_raises_fatal_error`): Validates fail-closed handling on truncated archive (`CorruptArtifactError`).
      - `E2E-AND-06` (`test_android_policy_evaluation_semantics_on_priv_and_001`): Validates all semantic branches of `PRIV-AND-001` across triggering evidence, clean pass, and coverage gaps.
    - Added full-pipeline Android determinism verification (`test_android_e2e_pipeline_determinism`) in `tests/determinism/test_determinism.py` validating byte-identical canonical JSON strings and report integrity hashes across repeated runs.
    - Created curated evaluation dataset `evaluation/datasets/android_privacy_v1.yaml` with positive triggering, negative control, coverage gap, and artifact-backed cases (`TC-AND-PRIV-001-POS`, `TC-AND-PRIV-001-NEG`, `TC-AND-PRIV-001-GAP`, `TC-AND-SCAN-001-ARTIFACT`).
    - Added evaluation contract test in `tests/contract/test_eval_contracts.py` confirming 100% precision, 100% recall, 0 false positives, 0 false negatives, and passing release gate.
    - Validated all 317 tests passing across the repository and 0 broken architecture contracts across all 6 layers with `lint-imports`.





