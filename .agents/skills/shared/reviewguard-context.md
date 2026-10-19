# ReviewGuard — Shared Product Context

This document establishes the universal context, core principles, and non-negotiable boundaries for all AI coding agents working on ReviewGuard. Every role-specific skill inherits these constraints.

---

## 1. Product Identity and Mission

ReviewGuard is an **open, deterministic, local-first mobile application compliance diagnostic system** for developers submitting applications to the Apple App Store and Google Play.

Its primary user-facing deliverable is the **Compliance Report**. The report synthesizes:
- Detected potential issues and observed technical conditions.
- Cryptographically verifiable technical observations.
- Authoritative platform policy references and citation context.
- Evidence sufficiency status and transparent detection limitations.
- Actionable, evidence-grounded remediation recommendations.
- Complete version provenance (scanner version, policy bundle version, report schema version).

> **Core Boundary:** ReviewGuard is a diagnostic pre-flight tool. It **must not** guarantee app-store acceptance, claim official platform endorsement, or represent static symbol references as proven runtime violations.

---

## 2. Foundational Architecture Constraints

The foundational release establishes a complete, deterministic, local vertical slice:

- **Core Engine:** Python 3.11+ implementing modular scanners, safe archive ingestion, and deterministic policy evaluation.
- **Input Boundaries:** Pydantic models validate all structured user inputs and configurations at application boundaries. No parallel custom validation frameworks.
- **Declarative Policies:** Versioned YAML rule files validated against JSON Schemas, using finite, typed comparison operators (`equals`, `contains`, `exists`, `in`, `greater_than`). Arbitrary code execution in policy definitions is strictly prohibited.
- **Local Persistence:** Local SQLite database storing scan metadata, extracted observations, rule evaluation results, findings, and local feedback.
- **Local-Only Service & UI:** Local FastAPI server bound to `localhost` serving a responsive, local-first web interface.
- **Testing:** Pytest suite covering unit, integration, contract, and air-gap security isolation.

---

## 3. Main Customer Scanning Workflow

The customer-facing runtime pipeline executes in a strict, sequential order:

$$\text{Select Artifact} \longrightarrow \text{Validate Input (Pydantic)} \longrightarrow \text{Ingest Safely} \longrightarrow \text{Extract Observations} \longrightarrow \text{Evaluate Rules} \longrightarrow \text{Generate Report} \longrightarrow \text{Persist \& Present Locally}$$

1. **Select Artifact:** Developer provides a local `.ipa` archive or `.app` directory.
2. **Validate Input:** Pydantic validates the scan request constraints and options.
3. **Ingest Safely:** Safe archive reader unpacks the artifact, enforcing strict ZIP-slip defenses, decompression bomb limits, entry caps, and temporary file isolation.
4. **Extract Observations:** Platform scanners extract immutable, typed `TechnicalObservation` records (e.g., manifest presence, parsed plist keys, Required Reason API symbols). Static symbol discovery is kept strictly separate from policy interpretation.
5. **Evaluate Rules:** Declarative policy engine evaluates applicable versioned YAML rules against extracted observations.
6. **Generate Report:** Findings builder maps observations and rule results into structured findings, links authoritative source citations, assesses evidence sufficiency, attaches remediation, and produces the canonical `ComplianceReport`.
7. **Persist & Present:** The report is saved to local SQLite and rendered in the CLI or frontend.

> **Operational Rule:** An empty findings list **never** implies universal compliance. The report explicitly documents performed checks, unsupported categories, and incomplete analyses.

---

## 4. The Offline Eval Harness

The **Eval Harness** is a dedicated development, QA, and CI system. It is **never** executed as a mandatory stage in an ordinary customer scan.

- **Primary Target:** The completed `ComplianceReport` (including its remediation recommendations).
- **Execution Truth:** The harness executes the *actual production scanning and policy engine* against curated, versioned fixtures (`evaluation/fixtures/`) and expected ground-truth datasets (`evaluation/datasets/`). It does not maintain a mock or separate copy of detection logic.
- **Evaluated Dimensions:**
  - Finding detection: True Positives, False Positives, False Negatives, Precision, Recall.
  - Technical evidence quality and sufficiency status accuracy.
  - Policy mapping and source reference attribution.
  - Severity correctness (reported separately from detection accuracy).
  - Remediation relevance, technical plausibility, and specificity.
  - Report completeness and format schema conformity.
  - Regression detection against frozen, approved baselines (`evaluation/baselines/`).
- **Deterministic Standard:** Zero LLM judges, AI scoring, or probabilistic models in the evaluation path.

---

## 5. Controlled Improvement Pipeline

Quality improvements are governed by a strict, human-in-the-loop lifecycle:

$$\text{Quality Gap} \longrightarrow \text{Candidate Change} \longrightarrow \text{Targeted Eval} \longrightarrow \text{Baseline Comparison} \longrightarrow \text{Regression Suite Pass} \longrightarrow \text{Human Approval} \longrightarrow \text{Versioned Release}$$

- **Feedback as Signals:** User feedback (e.g., reported false positives or store outcomes) constitutes unverified feedback signals. It is **never** automatic ground truth.
- **Rule Changes:** No agent may silently alter active rules, auto-promote candidate evaluation cases, or bypass required baseline comparisons.
- **Gate Integrity:** A favorable aggregate metric must never conceal a critical regression in an individual rule.

---

## 6. Privacy & Air-Gap Non-Negotiables

- **Zero Exfiltration:** Customer artifacts, code snippets, extracted symbols, scan history, reports, and feedback remain local by default.
- **Zero Remote Dependencies:** The core scan workflow operates 100% offline without network connectivity or cloud backend services.
- **No Cloud Telemetry:** No tracking, metrics reporting, or background data uploads without explicit, informed user initiation.

---

## 7. Explicit AI Prohibitions (Foundational Scope)

The foundational product is strictly deterministic. All agents **must not** implement or introduce dependencies on:
- LLM-based compliance reasoning or rejection-probability prediction.
- AI-generated appeal letters or copilot features.
- LLM-as-judge evaluation or model training/fine-tuning.
- Cloud-based AI endpoints, model routing, or external inference APIs.
- Automatic AI-driven rule modifications.
