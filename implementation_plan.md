# ReviewGuard: Architectural Foundation & Phased Implementation Plan

## Executive Overview
**ReviewGuard** is an open, deterministic, local-first mobile application review-risk and compliance verification system. Unlike SaaS portals or generic linters, ReviewGuard performs verifiable pre-flight compliance audits directly on the developer's machine. It guarantees zero artifact exfiltration, associates every finding with concrete technical evidence and authoritative platform policies, provides safe automated/guided remediation, and verifies fixes through deterministic rescans.

This plan details the full implementation roadmap for the foundational platform and the initial **iOS Privacy Manifest and Required Reason API** vertical slice.

---

## 1. System Philosophy & Non-Negotiable Principles

| Principle | Architectural Manifestation |
| :--- | :--- |
| **Local-First & Air-Gapped** | All binary analysis, manifest parsing, findings generation, and persistence happen locally via SQLite and filesystem storage. Zero telemetry or network egress. |
| **Deterministic First** | Policy evaluation operates purely on declarative logic (JSON/YAML) over extracted technical facts. No probabilistic LLM calls in the compliance path. |
| **Evidence Before Conclusions** | Every finding maps 1:1 to an immutable `Observation` (hash, file offset, plist key, symbol reference) and an authoritative `SourceReference`. |
| **Reproducible Evaluation** | A dedicated Evaluation Harness tests the *exact* production scanner and policy engine against versioned ground-truth fixtures, reporting precision, recall, and false-positive rates. |
| **Verified Fixes** | Generating a patch does not resolve an issue; resolution requires an explicit local rescan confirming elimination of the violation without regressions. |
| **No Fabricated Certainty** | Static symbol references are never claimed as proven runtime behavior. Ambiguous cases are classified with explicit evidentiary limitations. |

---

## 2. Directory & Component Layout

```text
reviewguard/
├── docs/                                  # Formal Architecture & Specification Documents
│   ├── REPOSITORY_ASSESSMENT.md           # Baseline status & green-field analysis
│   ├── PRD.md                             # Comprehensive Product Requirements Document
│   ├── ARCHITECTURE.md                    # Core architecture & component contracts
│   ├── IMPLEMENTATION_PLAN.md             # Execution blueprint (this document)
│   ├── FRONTEND_WORKFLOW.md               # User journey, screen specs & state machine
│   ├── DATA_MODEL.md                      # Canonical entity models & relational design
│   ├── SCHEMA_CATALOG.md                  # JSON Schema contract index & validation rules
│   ├── EVIDENCE_AND_SOURCE_POLICY.md      # Citation hierarchy, registry & provenance rules
│   ├── EVAL_PROGRAMME.md                  # Deterministic eval harness methodology
│   └── LOCAL_PRIVACY_MODEL.md             # Threat model, data isolation & zero-leak guarantees
│
├── rules/                                 # Declarative, Versioned Policy Rules
│   ├── schemas/                           # Rule schema definition
│   │   └── rule.schema.json
│   ├── manifest.yaml                      # Active ruleset manifest & version metadata
│   ├── sources/                           # Machine-readable authoritative source registry
│   │   ├── apple_privacy_sources.yaml
│   │   └── google_play_sources.yaml
│   ├── apple/                             # Apple App Store Compliance Rules
│   │   └── privacy/
│   │       ├── APPLE_PRIV_001_MISSING_MANIFEST.yaml
│   │       ├── APPLE_PRIV_002_INVALID_STRUCTURE.yaml
│   │       ├── APPLE_PRIV_003_REQUIRED_REASON_API.yaml
│   │       └── APPLE_PRIV_004_TRACKING_PURPOSE.yaml
│   └── google/                            # Google Play Compliance Rules (Extension Point)
│       └── manifest/
│           └── GOOGLE_PLAY_001_TARGET_SDK.yaml
│
├── schemas/                               # Canonical JSON Schema Contracts
│   ├── artifact.schema.json
│   ├── scan.schema.json
│   ├── observation.schema.json
│   ├── rule_evaluation_result.schema.json
│   ├── finding.schema.json
│   ├── fix_candidate.schema.json
│   ├── fix_verification_result.schema.json
│   ├── evaluation_case.schema.json
│   └── evaluation_run.schema.json
│
├── src/reviewguard/                       # Core Production Engine (Python)
│   ├── __init__.py
│   ├── cli.py                             # Unified CLI (`reviewguard scan`, `eval`, `serve`)
│   ├── common/                            # Shared Utilities & Cryptographic Helpers
│   │   ├── hashing.py
│   │   └── logging.py
│   ├── domain/                            # Canonical Pydantic Domain Models
│   │   ├── models.py
│   │   └── enums.py
│   ├── scanner/                           # Ingestion & Extraction Engine
│   │   ├── base.py                        # Abstract scanner interface & safety checks
│   │   ├── archive.py                     # Safe zip/ipa/directory bundle inspector
│   │   ├── ios_privacy.py                 # iOS PrivacyInfo.xcprivacy parser & symbol extractor
│   │   └── registry.py                    # Scanner module registry
│   ├── policy/                            # Declarative Policy Engine
│   │   ├── loader.py                      # Rule & Source YAML loader
│   │   ├── validator.py                   # Schema & integrity validation
│   │   ├── condition_evaluator.py         # Deterministic expression evaluator
│   │   └── engine.py                      # Rule evaluation orchestrator
│   ├── findings/                          # Findings Synthesis & Verification
│   │   ├── builder.py                     # Finding factory mapping observations to rules
│   │   ├── remediation.py                 # Deterministic fix generators (e.g., plist patching)
│   │   └── verifier.py                    # Rescan diff & verification evaluator
│   ├── storage/                           # Local SQLite Persistence
│   │   ├── db.py                          # Database initialization & migrations
│   │   └── repository.py                  # CRUD repository for scans, findings, runs
│   └── api/                               # Local FastAPI Service for Frontend
│       ├── app.py
│       └── routes.py
│
├── evaluation/                            # Deterministic Eval Harness (Zero LLM)
│   ├── fixtures/                          # Versioned Test Fixtures
│   │   ├── ios_valid_manifest/            # Valid PrivacyInfo.xcprivacy
│   │   ├── ios_missing_manifest/          # App bundle lacking privacy manifest
│   │   ├── ios_invalid_manifest/          # Malformed/corrupted XML/plist
│   │   ├── ios_undeclared_api/            # Code referencing FileTimestamp without reason
│   │   ├── ios_declared_api/              # Properly declared Required Reason API
│   │   └── ios_ambiguous_symbol/          # Low-confidence dynamic invocation
│   ├── datasets/                          # Ground-truth evaluation suites
│   │   └── ios_privacy_v1.yaml
│   ├── runner/                            # Production Pipeline Test Runner
│   │   └── eval_runner.py
│   ├── comparators/                       # Expected vs Actual Finding Matcher
│   │   └── comparator.py
│   └── metrics/                           # Precision, Recall, FPR & Denominator Tracker
│       └── calculator.py
│
├── frontend/                              # Local-First Interactive UI
│   ├── index.html                         # Modern, responsive single-page web app
│   ├── app.js                             # Local state machine, scan orchestration & API client
│   └── styles.css                         # Dark-mode glassmorphic design system
│
└── tests/                                 # Unit, Integration & Regression Suite
    ├── test_schemas.py
    ├── test_scanner.py
    ├── test_policy_engine.py
    ├── test_remediation_verifier.py
    ├── test_eval_harness.py
    └── test_privacy_isolation.py
```

---

## 3. Phased Implementation Roadmap

### Phase 1: Repository Assessment & Documentation Suite
* **Deliverables**: Complete set of 11 functional markdown specifications in `docs/` and root `README.md`.
* **Objective**: Define immutable contracts, data boundaries, threat models, and operational constraints prior to code generation.

### Phase 2: Canonical Data Models & JSON Schemas
* **Deliverables**: Production Pydantic models in `src/reviewguard/domain/` and corresponding JSON Schemas in `schemas/`.
* **Entity Coverage**: `Artifact`, `Scan`, `Observation`, `SourceReference`, `RuleDefinition`, `RuleEvaluationResult`, `Finding`, `FixCandidate`, `FixVerificationResult`, `EvaluationCase`, `EvaluationRun`.

### Phase 3: Declarative Policy Engine & Rule Registry
* **Deliverables**: Safe rule loader, schema validator, deterministic condition evaluator (`equals`, `contains`, `exists`, `in`, `greater_than`), and source registry.
* **Rules Implemented**:
  1. `APPLE_PRIV_001_MISSING_MANIFEST` (Critical Blocker)
  2. `APPLE_PRIV_002_INVALID_STRUCTURE` (Parse Failure / Invalid Plist)
  3. `APPLE_PRIV_003_REQUIRED_REASON_API` (Undeclared FileTimestamp, SystemBootTime, UserDefaults)
  4. `APPLE_PRIV_004_TRACKING_PURPOSE` (Tracking domains declared without matching tracking purposes)

### Phase 4: Local Scanner Engine (iOS Privacy Slice)
* **Deliverables**: Safe archive reader (ZIP slip protected, memory capped), `.app` bundle locator, `PrivacyInfo.xcprivacy` plist parser, static symbol detector for Required Reason API symbols (`NSUserDefaults`, `stat`, `fstat`, `systemUptime`, etc.).
* **Output**: Strictly typed, provenance-backed `Observation` records.

### Phase 5: Local Storage (SQLite) & Findings Engine
* **Deliverables**: SQLite schema migration and transactional repository.
* **Functionality**: Findings synthesis linking technical observations directly to official Apple developer guidelines and technotes. Zero network calls.

### Phase 6: Deterministic Evaluation Harness
* **Deliverables**: 6 controlled test fixtures, ground-truth dataset (`ios_privacy_v1.yaml`), evaluation runner, comparator, and metric calculator.
* **CLI Command**: `reviewguard eval --suite ios-privacy`.
* **Outputs**: Formatted console summary + machine-readable `evaluation/reports/report_*.json`.

### Phase 7: Safe Deterministic Remediation & Rescan Verifier
* **Deliverables**: Plist patch generator (e.g. injecting missing Required Reason dictionary entries), diff preview generator, explicit approval gate, and rescan verification engine.
* **Guarantee**: Issues are never marked `resolved` without an empirical rescan proving elimination.

### Phase 8: Local Dashboard UI & Local API Server
* **Deliverables**: Lightweight, dependency-free local FastAPI server and modern, glassmorphic UI (`frontend/`).
* **Capabilities**: Local file picker, real-time scan progress stages, multi-filter findings view, split-pane technical evidence & policy citation inspector, interactive fix & rescan verification.

### Phase 9: Verification, Test Suite & Air-Gap Audit
* **Deliverables**: Full test suite (`pytest`), offline execution audit confirming zero socket connections outside `localhost`, and regression test pass.

---

## 4. Verification & Validation Metrics

| Milestone | Target Metric | Verification Method |
| :--- | :--- | :--- |
| **Schema Validation** | 100% compliance across all rules & models | `pytest tests/test_schemas.py` |
| **Policy Engine** | 100% deterministic reproducibility | `pytest tests/test_policy_engine.py` |
| **Eval Harness Precision** | 1.0 (0 False Positives on controlled suite) | `reviewguard eval --suite ios-privacy` |
| **Eval Harness Recall** | 1.0 (0 False Negatives on controlled suite) | `reviewguard eval --suite ios-privacy` |
| **Fix Verification** | 100% verified status confirmation | Rescan verification test suite |
| **Privacy Isolation** | 0 outbound non-local network requests | Network socket monitoring test |

---

## User Confirmation Request
Please review this phased implementation plan. When you click **Proceed**, I will immediately begin executing **Phase 1** (Documentation Suite) followed sequentially by the core engine, evaluation harness, local dashboard, and comprehensive test suite.
