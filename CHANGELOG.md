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

- **Declarative Deterministic Policy Engine**
  - Deterministic condition evaluator (`src/reviewguard/policy/conditions.py`) supporting logical combinators (`all_of`, `any_of`, `none_of`) and predicates (`equals`, `contains`, `exists`, `in`, `matches`, `greater_than`, `starts_with`, `subset_of`).
  - Safe YAML policy loader and bundle validator (`policy/loader.py`, `bundle.py`) verifying schema conformance and authoritative source references.
  - Platform and artifact applicability matcher (`policy/applicability.py`).
  - Foundational compliance policies:
    - `PRIV-IOS-001`: Detects missing or empty iOS `PrivacyInfo.xcprivacy` manifests.
    - `PRIV-IOS-002`: Identifies undeclared Apple Required Reason APIs (e.g., `NSPrivacyAccessedAPITypeUserDefaults`, `FileTimestamp`, `SystemBootTime`).
    - `PRIV-AND-001`: Flags exported Android components lacking required permission protections.

- **Findings Synthesis & Deterministic Remediation**
  - Findings builder engine (`src/reviewguard/findings/builder.py`) mapping policy evaluation results and technical observations directly to platform review guidelines.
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
  - Security specifications: `docs/security/threat-model.md` and `privacy-model.md` outlining zero-egress, local-first air-gap guarantees.
  - Policy specifications: `docs/policy/evidence-sourcing.md` and `rule-lifecycle.md`.
  - Development and operations guides: `docs/development/setup.md`, `testing.md`, `repository-assessment.md`, `docs/operations/release-process.md`, and `troubleshooting.md`.

- **Comprehensive Automated Test Suite**
  - 208 passing tests across unit, contract, property, golden snapshot, determinism, and security categories:
    - Contract validation tests (`tests/contract/`) for rule schemas, finding contracts, and eval specifications.
    - Security tests (`tests/malicious/`, `tests/sandbox/`) validating Zip-Slip rejection, decompression bomb limits, sandboxing, and fail-closed isolation.
    - Property-based testing (`tests/property/`) using Hypothesis for locator roundtrips and path normalization.
    - Determinism tests (`tests/determinism/`) confirming identical scan outputs across repeated runs.
    - Unit tests for archive reading, AXML decoding, Plist parsing, policy evaluation, findings generation, reporting diffs, and exporters.

