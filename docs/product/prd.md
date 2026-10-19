
# ReviewGuard — Product Requirements Document

---

## Document Metadata

| Field | Value |
|---|---|
| **Document Title** | ReviewGuard Product Requirements Document |
| **File Path** | `docs/product/prd.md` |
| **Version** | 0.1.0-draft |
| **Status** | Draft — Not Yet Approved |
| **Authors** | ReviewGuard Product Team |
| **Last Updated** | 2026-10-15 |
| **Replaces** | N/A (initial standalone PRD) |
| **Classification** | Internal — Engineering Reference |

> **Important:** This document is the authoritative product specification for ReviewGuard. It defines what must be built, why, how it is evaluated, and which decisions remain unresolved. It does **not** describe what has been implemented. Implementation status is noted explicitly where established by repository evidence. All other capability descriptions are requirements, not confirmed facts.

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Product Overview](#2-product-overview)
3. [Product Vision](#3-product-vision)
4. [Product Principles and Non-Negotiable Decisions](#4-product-principles-and-non-negotiable-decisions)
5. [Problem Statement](#5-problem-statement)
6. [Target Users and Personas](#6-target-users-and-personas)
7. [Jobs to Be Done](#7-jobs-to-be-done)
8. [Value Proposition and Differentiation](#8-value-proposition-and-differentiation)
9. [Feature Scope, Release Status, and Non-Goals](#9-feature-scope-release-# MASTER PROMPT: Create a Full-Fledged Product Requirements Document for ReviewGuard
10. [Primary User Workflow](#10-primary-user-workflow)
11. [Artifact Ingestion and Scanning Requirements](#11-artifact-ingestion-and-scanning-requirements)
12. [Pydantic Input Validation](#12-pydantic-input-validation)
13. [Technical Observation Model](#13-technical-observation-model)
14. [Policy and Rules Engine](#14-policy-and-rules-engine)
15. [Findings, Evidence, Severity, and Limitations](#15-findings-evidence-severity-and-limitations)
16. [Compliance Report Structure](#16-compliance-report-structure)
17. [Remediation Recommendations](#17-remediation-recommendations)
18. [Local Persistence and History](#18-local-persistence-and-history)
19. [Local-First Architecture and Privacy](#19-local-first-architecture-and-privacy)
20. [Eval Harness Objectives and Architecture](#20-eval-harness-objectives-and-architecture)
21. [Evaluation Dataset and Expected Results](#21-evaluation-dataset-and-expected-results)
22. [Report Quality Metrics and Baseline Comparison](#22-report-quality-metrics-and-baseline-comparison)
23. [Controlled Improvement Pipeline](#23-controlled-improvement-pipeline)
24. [Policy-Source Governance and Traceability](#24-policy-source-governance-and-traceability)
25. [Frontend Information Architecture](#25-frontend-information-architecture)
26. [Functional Requirements Catalogue](#26-functional-requirements-catalogue)
27. [Non-Functional Requirements](#27-non-functional-requirements)
28. [Security Requirements](#28-security-requirements)
29. [Success Metrics](#29-success-metrics)
30. [Validation Strategy](#30-validation-strategy)
31. [Implementation Roadmap and Dependencies](#31-implementation-roadmap-and-dependencies)
32. [Risk Register](#32-risk-register)
33. [Acceptance Criteria](#33-acceptance-criteria)
34. [Assumptions and Unresolved Decisions](#34-assumptions-and-unresolved-decisions)
35. [Glossary](#35-glossary)
36. [Authoritative References and Source-Verification Notes](#36-authoritative-references-and-source-verification-notes)

---
## 1. Role and Mission

Act as a senior Product Manager, Staff Software Architect, Mobile Application Compliance Specialist, and Technical Documentation Engineer.

Your task is to author a comprehensive, implementation-ready **Product Requirements Document (PRD) for ReviewGuard from scratch**.

ReviewGuard is a privacy-first mobile application compliance analysis system designed to help developers identify potential app-store compliance issues, understand the technical and policy evidence behind those issues, and receive actionable remediation recommendations through a structured compliance report.

The PRD must comprehensively define the product, its intended users, capabilities, behavior, architecture constraints, evaluation methodology, improvement lifecycle, privacy requirements, and measurable acceptance criteria.

This document will serve as the primary product specification for future development by human engineers and AI coding agents.

### Mandatory instructions

1. Write a complete new PRD from a blank document structure.
2. Do not produce an update prompt, patch, amendment, change summary, or list of suggested edits to an existing PRD.
3. Inspect existing repository files only to understand the project, its current state, and decisions already established.
4. Do not blindly copy the existing implementation plan or system design. Synthesize the product requirements into one coherent document.
5. Do not implement application features, refactor the repository, or modify application code during this task.
6. Write the full document directly to `docs/product/prd.md`.
7. Do not produce a shallow outline that leaves the important sections for future completion.
8. Do not invent product capabilities, research results, accuracy claims, customer numbers, market sizes, or verified implementation status.
9. Distinguish confirmed requirements, proposed future capabilities, assumptions, and unresolved decisions.
10. Keep the document detailed enough to guide implementation without turning it into an unnecessarily prescriptive source-code design.

If `docs/product/prd.md` already exists, inspect it for context but author a complete standalone replacement, not an incremental update. Preserve unrelated repository files and existing implementation.

---

# PART I: PRODUCT IDENTITY AND VISION

## 2. Product Overview

Define ReviewGuard as a privacy-first compliance diagnostic system for mobile application developers working with Apple App Store and Google Play requirements.

The product aims to help developers move from uncertainty about compliance to an evidence-backed understanding of potential issues in a supported application artifact.

The primary product output is the **Compliance Report**.

A report brings together applicable findings, technical evidence, policy references, explanations, severity assessments, known limitations, and actionable remediation recommendations.

ReviewGuard should help a developer understand:

- What potential issue was detected.
- What technical condition was observed.
- Which policy requirement may be relevant.
- Why the finding was generated.
- What the available evidence establishes and what it does not establish.
- What change or investigation is recommended.
- Which scanner and policy versions produced the report.

The product must not guarantee acceptance by Apple or Google, claim official endorsement, or represent every static finding as a conclusively established policy violation.

## 3. Product Vision

Use this as the foundation of the vision:

**Help mobile developers reduce app-release compliance uncertainty through evidence-backed diagnostics, actionable remediation, and measurable improvements in report quality, while keeping customer analysis private by default.**

Explain the vision through these principles:

- Privacy by default.
- Evidence before conclusions.
- Deterministic and reproducible scanning.
- Clear policy traceability.
- Useful remediation rather than generic warnings.
- Measurable report quality.
- Controlled policy and scanner updates.
- Transparent limitations.
- Minimal architectural complexity.
- Customer control over application artifacts and scan results.

## 4. Product Principles and Non-Negotiable Decisions

The PRD must treat the following as established architectural decisions.

### 4.1 Local-first and privacy-first

The foundational product operates locally.

Customer artifacts, scan results, detailed technical evidence, reports, scan history, and user feedback remain local by default.

Do not require a cloud backend, cloud database, remote scanning service, or cloud-based report evaluation for the core workflow.

### 4.2 Deterministic foundation

The foundational implementation uses deterministic scanners, structured observations, declarative policy rules, predictable report generation, curated evaluation cases, and explicit release controls.

Do not introduce AI reasoning, LLM-based assessment, model training, LLM judges, or model routing into the current implementation.

### 4.3 Report-centric quality evaluation

The Compliance Report, including its remediation recommendations, is the primary target of the Eval Harness.

The Eval Harness measures whether the resulting report is correct, appropriately supported by evidence, properly mapped to policy requirements, and useful to developers.

It is not a mandatory evaluation stage in every customer's scan.

### 4.4 Pydantic for structured user input

Pydantic schemas validate structured inputs at application boundaries.

Do not create a separate generic user-input validation framework that duplicates these responsibilities.

Artifact safety and correct detection remain responsibilities of their appropriate components.

### 4.5 Controlled improvement

Evaluation failures and reviewed feedback may inform candidate improvements.

They must not automatically change active production rules, turn unverified reports into authoritative ground truth, or trigger unreviewed releases.

### 4.6 Honest capability boundaries

The PRD must distinguish architectural extensibility from implemented platform support.

A proposed Android scanner, an abstract interface, or a future feature does not establish that the corresponding capability already works.

---

# PART II: PROBLEM, USERS, AND VALUE PROPOSITION

## 5. Problem Statement

Describe the problems ReviewGuard is intended to address.

### 5.1 Policy interpretation complexity

Developers may find it difficult to translate platform requirements into concrete technical checks for their applications.

### 5.2 Fragmented technical diagnostics

Potential issues can arise in application manifests, privacy declarations, compiled artifacts, SDK integrations, metadata, screenshots, account workflows, and other components.

These categories require different evidence and detection approaches. A single universal static scanner cannot establish every type of compliance issue.

### 5.3 Weak or unexplained findings

A diagnostic warning without supporting evidence, policy context, detection rationale, and next steps may not help developers decide what to do.

### 5.4 Unclear remediation

Developers need remediation recommendations that explain what action may resolve a finding and why that action is relevant.

### 5.5 Uncertain diagnostic quality

Scanner changes and policy interpretations can introduce false positives, false negatives, missing evidence, incorrect severity, or irrelevant recommendations.

### 5.6 Privacy concerns

Developers may not want proprietary artifacts, source-related evidence, or detailed scan results transferred to an external service.

### 5.7 Lack of measurable improvement

A diagnostic product needs reproducible evaluation cases and regression testing to demonstrate that new rules and scanner changes genuinely improve its reports.

Treat these as problem hypotheses for product validation where evidence has not yet been collected. Do not present assumptions about the market as proven facts.

## 6. Target Users

Define the following initial personas.

### Persona A: Independent mobile developer

Needs to check a supported application artifact, understand potential issues, and decide how to address them.

### Persona B: Small mobile development team

Needs a repeatable pre-release compliance workflow, consistent findings, locally accessible scan history, and predictable behavior.

### Persona C: Mobile engineer or technical founder

Needs evidence-rich diagnostics, clear policy traceability, useful remediation, and control over proprietary application data.

### Persona D: ReviewGuard maintainer

Needs to improve scanner quality, curate evaluation cases, maintain policy rules, analyze regressions, and release validated improvements.

For each persona, specify objectives, frustrations, jobs to be done, required capabilities, and measurable indicators of success.

Mark customer research questions as unvalidated when no research evidence exists.

## 7. Jobs to Be Done

Include at least these user jobs:

- When preparing a mobile app release, I want to inspect my artifact for supported compliance issues.
- When I receive a finding, I want to understand the technical evidence and policy basis.
- When I evaluate a remediation recommendation, I want to know what action is relevant and why.
- When I rescan an application, I want to understand how the report differs from a previous report.
- When the scanner or policy bundle changes, I want to know which version produced my report.
- When I provide feedback, I want that feedback to remain private unless I explicitly choose to contribute it.

For internal maintainers:

- When scanner or policy logic changes, I want to compare candidate reports against known expected outcomes.
- When a regression is discovered, I want a reproducible evaluation case.
- When a candidate improves report quality, I want measurable evidence before releasing it.

## 8. Value Proposition and Differentiation

Describe the intended differentiation around:

1. Evidence-backed diagnostic findings.
2. Clear separation between technical observations and policy interpretation.
3. A useful Compliance Report with remediation recommendations.
4. An offline, deterministic Eval Harness that evaluates actual production reports.
5. A controlled improvement loop supported by curated datasets.
6. Local-first handling of customer artifacts and results.
7. Traceability between policy sources, rules, findings, and evaluation cases.

Do not claim that ReviewGuard is objectively more accurate than competitors without comparative evaluation data.

Do not define its differentiation merely by the number of features.

---

# PART III: PRODUCT SCOPE AND ROADMAP

## 9. Feature Scope and Release Status

Create a table defining every major capability, its description, status, dependencies, and reason for inclusion or deferral.

Use these statuses:

- **Foundational:** required for the initial working product.
- **Next-stage candidate:** suitable for a later release after foundational quality is established.
- **Future extension:** requires additional technical validation, research, or product design.
- **Out of scope:** explicitly not part of the current implementation.

### 9.1 Foundational capabilities

The initial working product must focus on a small end-to-end vertical slice that proves the architecture.

Include:

1. Local artifact selection and ingestion.
2. Safe archive inspection for supported formats.
3. Initial iOS privacy-manifest analysis.
4. Supported Required Reason API declaration checks where deterministic conclusions are technically justified.
5. Structured technical observations.
6. A declarative, versioned policy and rules engine.
7. Evidence-backed findings.
8. Authoritative policy references.
9. A structured Compliance Report containing remediation recommendations.
10. Pydantic models for validating structured user inputs.
11. Local SQLite persistence for appropriate scan data and history.
12. A working local CLI and/or frontend workflow.
13. A report-centric offline Eval Harness.
14. Versioned evaluation datasets and expected results.
15. Local feedback records.
16. Controlled evaluation-case curation.
17. Candidate rule and scanner evaluation.
18. Baseline comparison and regression reporting.
19. Human-controlled ruleset and release approval.
20. Automated tests, packaging, documentation, and applicable CI checks.

Identify which of these already exist versus which must be implemented, based on repository inspection.

### 9.2 Future feature candidates

Document the following as future candidates, not mandatory foundational deliverables:

- Android Manifest and target API analysis.
- Android DEX auditing.
- Broader SDK and dependency intelligence.
- Screenshot metadata verification.
- Privacy manifest generation assistance.
- Demo account health probes.
- Guideline 4.3 fingerprint analysis.
- App-store submission readiness checks.
- CI/CD integrations, including a GitHub Action.
- Fastlane integration.
- Broader report comparison and policy-coverage features.

Some of these capabilities may be technically difficult to establish using static analysis alone. Document their required evidence sources, feasibility questions, and dependencies.

### 9.3 Future AI capabilities

The previously discussed Appeal Copilot and other LLM-based features remain out of scope for the foundational release.

Explicitly defer:

- LLM-based compliance reasoning.
- AI-generated appeal letters.
- LLM judges for report evaluation.
- Model training and fine-tuning.
- Cloud-based AI processing of customer scan results.
- Rejection-probability prediction.
- Model routing.
- AI-based automatic rule modification.
- AI-based automatic learning from unverified feedback.
- MCP and IDE agent integrations.

The PRD may describe future opportunities but must not make them dependencies of the foundational product.

## 10. Explicit Non-Goals

State clearly that the initial ReviewGuard release is not:

- An official Apple or Google review service.
- A replacement for human compliance judgment.
- A guarantee that an application will be approved.
- A system capable of inferring every runtime behavior from static artifacts.
- A cloud-based storage service for customer builds.
- A default customer-data collection or telemetry product.
- An AI-powered rejection predictor.
- A system that automatically changes application artifacts without user approval.

---

# PART IV: CORE USER EXPERIENCE

## 11. Primary User Workflow

Document the intended customer workflow:

**Select Artifact → Validate Structured Input → Scan Artifact → Extract Observations → Evaluate Applicable Rules → Generate Compliance Report → Review Findings and Remediation → Save or Export Report**

Describe the responsibility of each stage, the user's actions, expected outputs, error states, and behavior when inputs or evidence are incomplete.

The report is the main deliverable of the workflow.

Do not insert an Eval Harness execution after every pipeline stage.

Do not require offline evaluation against the full curated dataset before displaying or saving each customer report.

## 12. Artifact Selection and Ingestion

Specify requirements for supported artifact selection, format identification, and safe ingestion.

Cover:

- Supported file formats.
- Format and extension mismatch handling.
- File-size limits.
- Malformed archives.
- Archive bombs and decompression limits.
- Path traversal.
- Unsafe archive entries.
- Temporary-file handling.
- Scan cancellation and failure.
- Unsupported-format messages.
- Preservation of the original artifact.
- Clear disclosure of supported analysis coverage.

Support for each file format must be declared explicitly and grounded in implementation capability.

Do not claim comprehensive APK, AAB, DEX, IPA, or source-code analysis unless that functionality exists and is tested.

## 13. User Input Validation with Pydantic

Define Pydantic as the standard approach for validating structured inputs at application boundaries.

Specify its use for applicable inputs such as:

- Scan requests.
- Supported scan configuration.
- User-selected options.
- Feedback submissions.
- Remediation requests where supported.
- Other explicitly defined structured API requests.

Require appropriate types, required fields, constraints, enums, and clear validation errors.

Do not build a parallel generic validation engine.

Explain the boundary of this responsibility: Pydantic validates structured data, but it does not establish that an archive is safe, a technical inference is correct, or a report is substantively reliable.

Avoid creating a separate report-quality validation stage in the customer runtime. Report quality belongs to the offline Eval Harness.

## 14. Scanning and Technical Observations

Define a deterministic scanning engine that extracts structured technical observations from supported artifacts.

Requirements include:

- Modular, platform-specific scanners.
- Explicit supported-format declarations.
- Stable observation structures.
- Artifact and parser provenance where appropriate.
- Predictable parsing behavior.
- Resource limits.
- Useful error handling.
- Partial-scan reporting.
- Reproducible results for equivalent inputs under equivalent scanner and policy versions.

Keep parsing and observation extraction separate from policy interpretation.

For the first iOS vertical slice, define the requirements for privacy-manifest parsing and applicable Required Reason API checks.

Critically, distinguish symbol or declaration discovery from proof of runtime use or an actual violation. If the evidence does not justify a definitive conclusion, the report must express that limitation.

## 15. Policy and Rules Engine

Specify a data-driven engine using version-controlled YAML rules, JSON Schema validation, and typed internal models, including Pydantic models where suitable.

Each applicable rule should include:

- Stable rule ID.
- Platform and category.
- Description.
- Relevant source references.
- Applicability conditions.
- Supported deterministic detection conditions.
- Required evidence.
- Severity and rationale.
- Remediation guidance.
- Evaluation case references.
- Policy version or effective-date information where available.
- Rule status.
- Change history or version provenance.

The rules engine must support only explicitly defined operators and must reject unsupported expressions. It must never execute arbitrary code embedded in policy files.

Do not assume that Apple or Google publishes a single complete machine-readable feed of all review requirements.

Ambiguous interpretations must not silently become definitive active rules. Mark them as experimental, limited, or awaiting review where appropriate.

## 16. Findings and Evidence

Describe how findings are represented within the report.

Each finding should contain, where applicable:

- Stable finding and rule identifiers.
- Category and severity.
- Explanation.
- Technical evidence.
- Relevant policy references.
- Detection rationale.
- Evidence sufficiency or status.
- Known limitations.
- Remediation recommendation.
- Relevant artifact or observation reference.

Keep technical evidence separate from policy evidence.

**Technical evidence** supports a claim about the inspected artifact or an observation extracted from it.

**Policy evidence** supports the interpretation of the platform requirement.

Neither a policy citation alone nor an unqualified symbol reference is automatically sufficient to establish a violation.

The report must distinguish observed facts, rule-based interpretations, uncertain conclusions, and unsupported checks.

## 17. Severity and Evidence Sufficiency

Define a transparent severity taxonomy, such as Critical, High, Medium, Low, and Informational, subject to applicability to the actual rules.

Severity must be determined by documented rule logic and relevant impact, not simply by the presence of a string or symbol.

Represent evidence sufficiency independently from severity.

Explain appropriate statuses for confirmed technical conditions, potential issues, insufficient evidence, informational observations, partial scans, and unsupported analysis.

Do not collapse severity, confidence, and evidence sufficiency into one misleading score.

## 18. Remediation Recommendations

Remediation is an essential part of the Compliance Report.

Define how each recommendation should describe:

- The identified issue it addresses.
- The intended corrective action.
- Why the action is relevant.
- The affected technical area, file, or configuration where known.
- Whether the guidance is manual or suitable for deterministic automation.
- Expected outcome and limitations.
- Any prerequisite or ambiguity that needs developer attention.

The recommendation must be grounded in the finding and available evidence.

Avoid generic remediation that does not address the actual condition.

Do not promise that applying a recommendation guarantees approval.

Keep actual automated fix application, patch management, and fix verification as separate capabilities that require explicit scope and safety design before implementation. They are not mandatory stages in the foundational scan pipeline or prerequisites for report-level evaluation.

## 19. Compliance Report Requirements

The PRD must define the Compliance Report as the canonical user-facing product output and principal evaluation artifact.

Design a stable structured representation, preferably JSON, that can be consumed by the CLI, frontend, report exporter, and Eval Harness.

Reuse existing models if appropriate rather than creating duplicates.

The report should include:

### A. Metadata

- Report ID.
- Scan ID.
- Generation timestamp.
- Report schema version.
- Scanner version.
- Policy bundle version.
- Platform.
- Artifact reference and hash where appropriate.
- Scan status.
- Supported and unsupported checks.

### B. Summary

A concise explanation of the scan's outcome, supported coverage, and important findings.

An empty findings list must not imply universal compliance.

### C. Findings

Structured findings with stable rule identifiers, severity, explanation, technical evidence, policy references, and limitations.

### D. Remediation

Actionable recommendations associated with their relevant findings.

### E. Limitations and coverage

Clearly identify incomplete analysis, unsupported formats, insufficient evidence, and areas not assessed.

### F. Provenance

Retain the versions required to interpret and reproduce the report.

Report serialization and normal structural correctness should be handled through the application's ordinary data models and contracts where appropriate.

Do not add a separate runtime Eval Harness gate before a customer receives a report.

---

# PART V: THE EVAL HARNESS

## 20. Purpose and Core Design

The Eval Harness is a foundational development and quality-assurance system.

Its primary responsibility is to evaluate the quality of the completed Compliance Report, including its remediation recommendations, against curated, versioned evaluation cases.

It determines whether changes to the scanner, rules, evidence extraction, finding construction, or report generation improve the resulting reports without unacceptable regressions.

The principal evaluation workflow is:

**Curated Evaluation Case → Production Scanner and Policy Engine → Compliance Report → Expected-versus-Actual Comparison → Metrics and Regression Analysis → Evaluation Result**

The Eval Harness must execute the actual production implementation. It must not implement a separate copy of the detection or remediation logic solely for evaluation.

## 21. Separate Three Responsibilities

Clearly distinguish these systems in the PRD.

### A. Pydantic input validation

Validates structured inputs such as scan requests, configuration, and supported options.

It does not determine whether report findings are correct.

### B. Ordinary software tests

Unit, integration, contract, and security tests verify component behavior, correct serialization, archive safety, database operations, parser behavior, policy evaluation, and similar software requirements.

They remain necessary but do not independently establish overall report quality.

### C. Offline Eval Harness

Runs the real production scan workflow over curated fixtures and evaluates the resulting Compliance Reports against expected outcomes.

It evaluates report correctness, evidence quality, policy mapping, severity, remediation, completeness, and regression behavior.

It must not be inserted after every step of an ordinary customer scan.

## 22. Required Evaluation Dimensions

### 22.1 Finding detection

Measure whether the expected findings appear and unexpected findings are avoided.

Support suitable measures including true positives, false positives, true negatives, false negatives, precision, and recall.

Document the exact matching criteria and denominators.

### 22.2 Evidence quality

Evaluate whether the report contains appropriate technical evidence, correctly associates observations with findings, supports its claims, and represents limitations accurately.

### 22.3 Policy mapping

Evaluate whether findings use appropriate rules and authoritative source references for the specific case and applicable policy version.

### 22.4 Severity correctness

Compare assigned severity with expected severity.

Report severity errors separately from detection errors.

### 22.5 Explanation quality

Evaluate whether the explanation is consistent with the technical evidence and explains why the finding was produced.

Use deterministic assertions, structured expectations, and curated examples during the foundational phase. Do not introduce LLM-based judges.

### 22.6 Remediation quality

This is a central evaluation requirement.

Assess whether recommendations are:

- Relevant to the identified finding.
- Technically plausible.
- Actionable.
- Consistent with the available evidence.
- Consistent with the applicable policy.
- Appropriately specific.
- Free from unrelated or unsafe proposed actions.
- Honest about uncertainty and limitations.
- Consistent with the expected remediation category or action.

Use structured expected remediation fields and defined assessment criteria where possible.

### 22.7 Report completeness

Evaluate the presence and correctness of required report metadata, finding identifiers, technical evidence, policy references, remediation fields, status, and version provenance.

### 22.8 Regression behavior

Detect when a proposed scanner, ruleset, or report-generation change causes a previously correct report to lose a required finding, gain an unsupported finding, use incorrect severity, lose evidence, or produce worse remediation.

Ignore known nondeterministic fields such as timestamps or harmless ordering differences when normalizing reports for comparison. Preserve differences that matter to product behavior.

## 23. Evaluation Dataset

Define a structured evaluation-case model containing suitable fields:

- Case ID.
- Suite or category.
- Platform.
- Fixture reference and integrity hash.
- Expected findings.
- Expected technical evidence.
- Expected policy references.
- Expected severity.
- Expected remediation characteristics.
- Expected report status.
- Expected limitations.
- Applicable policy version.
- Source provenance and licensing status.
- Label quality.
- Review status.
- Dataset version.

Support positive, negative, edge, regression, incomplete-evidence, policy-mapping, severity, and remediation-quality cases.

Only adequately curated cases should count as authoritative expected outcomes.

User feedback, third-party anecdotes, and app-store acceptance or rejection results are not automatically ground truth.

Keep customer-derived artifacts and reports out of shared datasets by default. Prefer synthetic fixtures, reproducible examples, and appropriately licensed materials.

## 24. Evaluation Output and Metrics

Produce readable reports and machine-readable evaluation results.

Include:

- Expected versus actual findings.
- Missing and unexpected finding counts.
- Per-rule and per-category outcomes.
- Precision and recall where applicable.
- Evidence-quality failures.
- Policy-mapping failures.
- Severity mismatches.
- Remediation-quality failures.
- Report completeness failures.
- Regression details.
- Dataset coverage and sample counts.
- Evaluation duration and parsing failures where useful.

For every metric, define the calculation, denominator, sample population, and limitations.

Do not invent accuracy percentages or select arbitrary performance thresholds without adequate evidence.

Allow evaluation gates to be configured and revised as representative datasets grow. Critical safety and policy requirements may require hard gates even when the overall suite performs well.

Never allow a favorable aggregate score to conceal a severe regression in an important rule.

## 25. Baseline Comparison

Every material candidate change should be evaluated against an established baseline.

The comparison must identify:

- Candidate scanner version.
- Candidate policy bundle version.
- Report schema version.
- Dataset version.
- Baseline identifier.
- Improvements.
- Regressions.
- Newly failing cases.
- Previously failing cases that now pass.
- Per-rule and per-category differences.

Define a process for creating, validating, and approving baselines.

Do not silently replace a trusted baseline with a weaker candidate to make evaluation results appear acceptable.

## 26. Evaluation Execution and Commands

Document the expected CLI capabilities, aligned with the actual repository implementation.

Possible command patterns are:

`reviewguard eval`

`reviewguard eval --suite ios-privacy`

`reviewguard eval --case IOS-PRIV-001`

`reviewguard eval --compare baseline candidate`

These are requirements to consider, not claims that the commands already exist.

The harness should support targeted evaluation during development and the appropriate broader suite before release.

Core evaluation must operate on local fixtures without requiring a cloud evaluation service.

---

# PART VI: CONTROLLED PRODUCT IMPROVEMENT PIPELINE

## 27. Improvement Pipeline Overview

Document the complete improvement lifecycle:

**Compliance Report → Evaluation Results → Identified Quality Gap → Candidate Improvement → Eval Harness → Baseline Comparison → Human Approval → Versioned Release → Regression Evaluation**

The report-level evaluation results are the main mechanism for determining whether changes improve ReviewGuard.

An evaluation failure identifies a quality gap. It does not authorize automatic modification of production rules or code.

## 28. Sources of Improvement

Improvement proposals may originate from:

- Failed or regressed evaluation cases.
- Confirmed scanner defects.
- Incorrect evidence extraction.
- Incorrect policy mapping.
- Severity errors.
- Missing findings.
- False positives or false negatives.
- Ineffective remediation recommendations.
- Verified changes in authoritative policy documentation.
- Reviewed user feedback.
- Reproducible technical edge cases.

Each proposed change should identify the affected behavior and expected benefit.

## 29. Candidate Change Workflow

Require the following controlled process:

1. Identify and document the quality gap.
2. Link the issue to the affected evaluation cases.
3. Propose a targeted change.
4. Modify the relevant scanner, rules, evidence mapping, or report generation logic.
5. Run targeted evaluation cases.
6. Compare the candidate with its baseline.
7. Execute the required broader regression suite.
8. Review all unacceptable regressions.
9. Obtain human approval where required.
10. Release a versioned update.
11. Verify the released candidate using the designated regression suite.
12. Retain evaluation and release provenance.

Do not allow the Eval Harness to silently modify active rules, automatically promote candidate cases, or release code changes.

## 30. Feedback and Case Curation

Allow the customer to provide local feedback such as:

- Potential false positive.
- Potential missed finding.
- Insufficient evidence.
- Incorrect severity.
- Irrelevant remediation.
- App accepted or rejected after submission.

Treat all of these as feedback signals.

A user's disagreement does not automatically prove a finding is false. App acceptance does not prove every report finding was correct, and rejection does not establish that a particular static finding was the cause.

Before any candidate case becomes an authoritative evaluation case, require suitable technical reproduction or evidence, provenance checks, label review, and explicit dataset inclusion.

## 31. Privacy-Preserving Improvement

Customer analysis remains local by default.

Do not automatically upload:

- Customer artifacts.
- Reports.
- Technical evidence.
- Scan history.
- Feedback.
- Proprietary code or metadata.

Future voluntary contribution may be considered separately, but it must not be a prerequisite for product operation.

If implemented later, it should require explicit consent, review of the exact proposed contribution, minimization, appropriate sanitization, licensing checks, and traceable provenance.

The foundational improvement pipeline can operate on the product's own fixtures, public-source-derived rules where permitted, synthetic examples, and appropriately curated data.

---

# PART VII: POLICY SOURCES AND EVIDENCE GOVERNANCE

## 32. Authoritative Source Strategy

The PRD must document the source strategy for policy-related capabilities.

Official Apple and Google documentation should be the primary source for applicable platform requirements and technical behavior.

### Apple references

- App Review: https://developer.apple.com/app-store/review/
- App Review Guidelines: https://developer.apple.com/app-store/review/guidelines/
- Privacy manifest files: https://developer.apple.com/documentation/bundleresources/privacy-manifest-files
- Required Reason APIs: https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api
- Technical Note TN3183: https://developer.apple.com/documentation/technotes/tn3183-adding-required-reason-api-entries-to-your-privacy-manifest
- Describing data use in privacy manifests: https://developer.apple.com/documentation/bundleresources/describing-data-use-in-privacy-manifests
- Complete review information: https://developer.apple.com/help/app-review/before-submitting-for-review/complete-review

### Android and Google Play references

- Google Play Developer Program Policy: https://support.google.com/googleplay/android-developer/answer/18258653?hl=en
- Google Play Policy Archive: https://support.google.com/googleplay/android-developer/answer/13386702?hl=en
- Google Play Policy Deadlines: https://support.google.com/googleplay/android-developer/table/12921780?hl=en
- Google Play Data Safety: https://support.google.com/googleplay/android-developer/answer/10787469?hl=en
- Android app manifest overview: https://developer.android.com/guide/topics/manifest/manifest-intro
- Android DEX format: https://source.android.com/docs/core/runtime/dex-format
- Google Play target API requirements: https://developer.android.com/google/play/requirements/target-sdk

Treat these as initial source references. Verify relevant content, section identifiers, effective dates, and current interpretations before relying on them for a specific active rule.

Do not invent what a source says or claim to have verified it if it has not been checked.

Distinguish official platform policy from technical documentation, vendor-specific documentation, community reports, internal hypotheses, and user anecdotes.

## 33. Policy Rule Lifecycle

Document the process for maintaining declarative rules:

**Authoritative Source Reviewed → Rule Proposed → YAML Authored → Schema Validated → Evaluation Cases Prepared → Eval Harness Run → Regression Review → Human Approval → Versioned Policy Bundle Released**

Rules should have stable identifiers, source references, applicable policy context, evaluation coverage, and a version or status.

Use statuses such as draft, experimental, active, and deprecated where appropriate.

No rule should become active merely because a source page changed or an unverified community report describes a rejection.

Rules with ambiguous interpretation should remain limited, experimental, or unresolved until the evidence supports stronger claims.

Do not silently alter historical reports after policy updates.

## 34. Source and Evidence Traceability

Define the following relationship:

**Authoritative Source → Policy Rule → Technical Observation → Finding → Compliance Report → Expected Evaluation Result**

The remediation recommendation should link to the finding it addresses.

Define the fields of a source reference, as applicable:

- Source ID.
- Publisher.
- Title.
- URL.
- Source type.
- Relevant section, heading, or anchor.
- Retrieval date.
- Last verification date.
- Effective date or source version where known.
- Content hash or version metadata where suitable.
- Authority level.
- Usage and interpretation notes.

Keep policy-source traceability separate from technical evidence provenance.

Do not unnecessarily reproduce entire policy pages. Maintain concise rule definitions, appropriate context, and source links while respecting licensing and terms.

---

# PART VIII: LOCAL ARCHITECTURE AND DATA OWNERSHIP

## 35. Product Architecture

Define the major product components and their responsibilities.

The foundational architecture should consist of:

- Local frontend.
- Local application service.
- Pydantic input models.
- Artifact ingestion and deterministic scanner.
- Structured technical observations.
- Declarative policy engine.
- Evidence-backed finding construction.
- Compliance Report generator.
- Local SQLite persistence.
- Offline Eval Harness for development and CI.
- Curated development evaluation datasets.
- Versioned rules and schema resources.

Use a local FastAPI service if that fits the existing application architecture.

Use modular boundaries rather than microservices.

Do not introduce cloud infrastructure, distributed queues, or unnecessary databases without a demonstrated requirement.

## 36. Technology Constraints

Use the actual repository to ground technology decisions. The established direction favors:

- Python for scanning and deterministic policy logic.
- Pydantic for typed data models and structured user input.
- YAML as the authored format for policy rules.
- JSON Schema for rule/schema validation where applicable.
- SQLite for local customer data.
- Pytest for tests and offline evaluation.
- A local frontend appropriate to the existing stack.

Treat these as architectural preferences and constraints, not justification for unnecessary technology migrations.

Document any deviation that is necessary for the actual implementation.

## 37. Local Data Model

Define the purpose and relationships of the core product entities:

- `Artifact`
- `Scan`
- `Observation`
- `SourceReference`
- `RuleDefinition`
- `Finding`
- `ComplianceReport`
- `RemediationRecommendation`
- `FindingFeedback`
- `EvaluationCase`
- `DatasetVersion`
- `EvaluationRun`
- `EvaluationCaseResult`
- `EvaluationReport`
- `RuleChangeProposal`
- `ReleaseApproval`

Reuse existing names where suitable and avoid duplicate domain entities.

The PRD should explain the conceptual data model, identifiers, key relationships, lifecycle, and versioning requirements without prescribing every database column unnecessarily.

Customer records and shared development evaluation data must remain separate.

## 38. Offline Operation and Updates

The following customer capabilities should work offline with the installed scanner and ruleset:

- Artifact scanning.
- Deterministic rule evaluation.
- Compliance Report generation.
- Local history and report viewing.
- Local exports.
- Available rules and schemas.

Optional future policy updates may use a network connection, but they must not be required for the basic scan workflow.

Future policy-bundle distribution must include integrity and provenance controls.

Do not introduce default cloud report storage, cloud synchronization, telemetry, or remote evaluation of customer scans.

---

# PART IX: FRONTEND REQUIREMENTS

## 39. Information Architecture

Specify the functional requirements for the frontend.

### Dashboard

Provide an entry point for starting scans and accessing local scan history.

### New Scan

Allow supported artifact selection, clear input validation errors, scan initiation, and appropriate progress or error states.

### Compliance Report

Present the summary, scope, findings, technical evidence, policy references, severity, remediation, and detection limitations in a structured way.

### Finding Details

Allow the user to understand why a finding was produced and inspect the evidence and applicable policy references.

### Scan History

Display locally saved reports and their scanner and policy versions.

### Report Comparison

Where implemented, allow users to identify meaningful differences between historical reports.

Distinguish changes caused by different artifacts from changes caused by updated scanner logic or policy rules.

### Feedback

Allow users to annotate findings locally without automatically transmitting information.

### Settings

Expose supported local preferences and policy-bundle information.

Do not display non-existent cloud, AI, or contribution functionality.

Internal development tools for datasets, evaluation reports, candidate rule changes, and release approvals should be kept separate from the regular customer interface.

## 40. User Interface States

Specify expected handling of:

- Empty history.
- Unsupported artifact format.
- Invalid input.
- Malformed artifact.
- Scan in progress.
- Scan cancellation.
- Scan failure.
- Partial scan.
- Completed scan with findings.
- Completed scan without findings.
- Incomplete evidence.
- Unsupported checks.
- Missing or unavailable policy references.
- Report export failure.

The UI must not declare an application compliant merely because a scan produced no findings.

---

# PART X: REQUIREMENTS CATALOGUE

## 41. Functional Requirements

Create a detailed requirements catalogue with stable IDs.

Use a consistent priority system:

- P0: Essential for the foundational release.
- P1: Important subsequent capability.
- P2: Future enhancement.

Cover these areas:

1. Artifact input and safety.
2. Input validation.
3. Scanning and observations.
4. Policy and rules management.
5. Findings and technical evidence.
6. Compliance Report generation.
7. Remediation recommendations.
8. Local persistence.
9. Frontend and CLI.
10. Offline Eval Harness.
11. Evaluation datasets and expected results.
12. Baseline comparison and regression analysis.
13. Feedback and curation.
14. Rule-change approval.
15. Versioned policy bundles.
16. Source provenance.
17. Privacy and offline operation.

For each requirement, provide:

- Requirement ID.
- Name.
- Description.
- Priority.
- User or business rationale.
- Preconditions.
- Expected behavior.
- Failure behavior.
- Acceptance criteria.
- Validation or test method.
- Dependencies.
- Current status when established by repository evidence.

Requirements must be testable. Avoid vague statements such as "the scanner should be smart" or "reports must be highly accurate."

## 42. Non-Functional Requirements

Define measurable or testable requirements in these areas.

### Privacy

Local processing and storage by default, no automatic scan uploads, and explicit controls for any future sharing.

### Security

Archive safety, path handling, resource limits, safe local API exposure, input constraints, secrets handling, dependency maintenance, and remediation safeguards.

### Reliability

Predictable failures, reproducibility, local persistence, database integrity, and clear scan-status semantics.

### Performance

Define how to measure scanning time, memory consumption, and evaluation-suite runtime on representative fixtures.

Do not fabricate performance benchmarks. Document provisional targets only when there is a reasoned basis for them.

### Maintainability

Clear component boundaries, stable schemas, versioned rules, documented interfaces, and maintainable tests.

### Portability

Use appropriate filesystem paths and platform-specific handling for the operating systems ReviewGuard intends to support.

### Offline capability

The core customer workflow must not rely on cloud availability.

### Versioning

Reports and evaluation results must retain sufficient version context to interpret and compare them later.

---

# PART XI: METRICS AND VALIDATION

## 43. Report Quality Metrics

Define the metrics used to measure report quality:

- Finding precision and recall.
- False-positive and false-negative counts.
- Evidence correctness and completeness.
- Policy mapping correctness.
- Severity correctness.
- Explanation support and completeness.
- Remediation relevance and actionability.
- Report completeness.
- Regression count.
- Supported-rule evaluation coverage.
- Parsing and unsupported-input failure rates.

Describe the definition and limitations of each metric.

Avoid relying on one aggregate score.

The product should be able to report quality separately for each rule category and individual rule, where enough labeled cases exist.

## 44. Product Workflow Metrics

Propose ways to measure:

- Successful scan completion.
- Time to obtain a report.
- Time needed for a developer to understand a finding.
- Usefulness of remediation recommendations.
- Frequency of recurring or unresolved findings.
- Feedback on report quality.
- Successful offline operation.

Do not make mandatory telemetry a prerequisite for measuring these metrics.

Use local diagnostics, internal evaluation reports, and properly consented research data where appropriate.

## 45. Validation Strategy

Describe how the product assumptions and technical behavior will be validated using:

- Representative artifact fixtures.
- Positive and negative cases.
- Curated expected reports.
- Policy expert review.
- Reproducibility testing.
- Security testing.
- Developer usability testing.
- Regression evaluations.

Clearly distinguish proposed validation methods from completed results.

---

# PART XII: ROADMAP, DEPENDENCIES, AND RISKS

## 46. Implementation Roadmap

Organize the roadmap around dependencies rather than invented calendar dates.

### Phase 1: Product and architecture foundation

- Define canonical domain models.
- Define Pydantic input schemas.
- Establish safe artifact ingestion.
- Establish scanner and rules interfaces.
- Define the initial report contract.

### Phase 2: Deterministic iOS vertical slice

- Implement privacy-manifest analysis.
- Implement supported Required Reason API declaration checks.
- Extract technical observations.
- Evaluate applicable policy rules.
- Generate evidence-backed findings and remediation recommendations.
- Save and present the Compliance Report locally.

### Phase 3: Report-centric Eval Harness

- Build curated fixtures.
- Define expected reports.
- Execute the real production scanner and policy engine.
- Compare generated reports with expected results.
- Calculate report quality metrics.
- Generate baseline and regression reports.

### Phase 4: Controlled improvement loop

- Introduce local feedback records.
- Curate candidate evaluation cases.
- Version datasets and baselines.
- Evaluate candidate rule and scanner changes.
- Introduce review and release approval controls.

### Phase 5: Product hardening

- Complete frontend and CLI workflows.
- Strengthen security and error handling.
- Add relevant CI checks.
- Validate packaging and offline behavior.
- Finalize operational documentation.

### Phase 6: Future extensions

Evaluate Android support, broader rule categories, CI/CD integrations, and other candidate features only after the foundational product demonstrates useful report quality.

For every phase, define dependencies, deliverables, entrance criteria, exit criteria, and unresolved risks.

Do not invent deadlines or claim completion without evidence.

## 47. Risk Register

Create a risk register covering:

- False positives.
- False negatives.
- Overinterpretation of static evidence.
- Weak remediation.
- Incomplete or outdated policies.
- Incorrect source interpretation.
- Small or unrepresentative evaluation datasets.
- Metrics that hide regressions.
- Unverified user feedback.
- Malicious or malformed artifacts.
- Unsafe archive extraction.
- Accidental customer-data transmission.
- Historical report comparisons across changing versions.
- Excessive foundational scope.
- Premature implementation of AI or cloud infrastructure.

For each risk, document impact, likelihood where assessable, mitigation, validation method, and remaining uncertainty.

---

# PART XIII: ACCEPTANCE CRITERIA

## 48. Foundational Release Definition of Done

Specify explicit acceptance criteria. At minimum, the product must demonstrate that:

1. A supported artifact can be analyzed locally.
2. Structured user input is validated by Pydantic schemas.
3. The scanning engine extracts reproducible technical observations for supported checks.
4. The deterministic policy engine evaluates applicable versioned rules.
5. The system generates a structured Compliance Report with findings, technical evidence, policy references, limitations, and remediation where applicable.
6. Unsupported conclusions are not presented as confirmed violations.
7. Reports retain the relevant scanner, report-schema, and policy-bundle versions.
8. The report can be presented and saved locally.
9. The offline Eval Harness executes the actual production scanning and report-generation implementation.
10. The harness evaluates reports against curated expected results.
11. Evaluation identifies missing and unexpected findings.
12. Evaluation measures evidence, policy mapping, severity, remediation, and report completeness where the cases support such assessment.
13. A deliberately introduced regression is detected.
14. Candidate changes can be compared against a known baseline.
15. Quality improvements cannot bypass required regression checks and human approval.
16. User feedback does not automatically become ground truth or modify active rules.
17. Customer data is not automatically uploaded for scanning or improvement.
18. The core workflow does not require network access.
19. The foundational product does not require AI, LLM judging, model training, or cloud processing.
20. The actual implementation status and supported coverage are documented honestly.

For each criterion, define what evidence would demonstrate that it has passed.

Do not mark a criterion completed just because it appears in the PRD.

---

# PART XIV: FINAL DOCUMENT STRUCTURE

## 49. Required PRD Organization

Write `docs/product/prd.md` as a complete, standalone document using a consistent heading hierarchy, detailed table of contents, stable requirement IDs, Mermaid diagrams, and structured tables.

Organize it into the following sections:

1. Document metadata, version, status, and ownership.
2. Executive summary.
3. Product overview and vision.
4. Product principles.
5. Problem statement.
6. Target users and personas.
7. Jobs to be done.
8. Value proposition and differentiation.
9. Scope, release status, and non-goals.
10. User journeys and workflows.
11. Artifact ingestion and scanning requirements.
12. Pydantic input validation.
13. Technical observation model.
14. Policy and rules engine.
15. Findings, evidence, severity, and limitations.
16. Compliance Report structure.
17. Remediation recommendations.
18. Local persistence and history.
19. Local-first architecture and privacy.
20. Eval Harness objectives and architecture.
21. Evaluation dataset and expected results.
22. Report quality metrics and baseline comparison.
23. Controlled improvement pipeline.
24. Policy-source governance and traceability.
25. Frontend information architecture.
26. Functional requirements catalogue.
27. Non-functional requirements.
28. Security requirements.
29. Success metrics.
30. Validation strategy.
31. Implementation roadmap and dependencies.
32. Risks and mitigations.
33. Acceptance criteria.
34. Assumptions and unresolved decisions.
35. Glossary.
36. Authoritative references and source-verification notes.

Include sufficient substantive detail in every applicable section. Do not pad the document by repeating the same principle under multiple headings.

## 50. Mandatory Diagrams and Tables

Include:

1. Product context diagram.
2. Main customer scanning pipeline.
3. Example compliance-report structure and relationships.
4. Report-centric Eval Harness flow.
5. Controlled improvement pipeline.
6. Customer-data privacy boundary.
7. Policy-source-to-report traceability.
8. Feature scope and release-status matrix.
9. Component responsibility table.
10. Functional requirements table.
11. Non-functional requirements table.
12. Evaluation metric definition table.
13. Roadmap and dependency table.
14. Risk and mitigation table.
15. Release acceptance-criteria checklist.

Use Mermaid for flowcharts and architecture relationships when practical.

All diagrams must distinguish customer runtime behavior from offline development and release activities.

---

# PART XV: DOCUMENT QUALITY CONTROL

## 51. Writing Standards

The PRD must be clear enough for product stakeholders and sufficiently precise for engineering implementation.

It must be:

- Comprehensive.
- Internally consistent.
- Specific and testable.
- Explicit about scope and non-goals.
- Honest about uncertainty and evidence limits.
- Grounded in authoritative sources when making platform-policy claims.
- Consistent with a local-first deterministic foundation.
- Free of invented benchmarks or unsupported market claims.

Use requirement IDs such as `FR-SCAN-001`, `FR-REPORT-001`, `FR-EVAL-001`, and `NFR-PRIV-001` where appropriate.

Separate mandatory behavior from recommendations and optional future extensions.

When a decision remains unresolved, record it in an assumptions and open-decisions register, including why it matters and what evidence or work would resolve it.

## 52. Final Self-Review

Before finalizing the PRD, review it as a skeptical product architect.

Check that:

- The Compliance Report is the central user-facing deliverable.
- The Eval Harness primarily evaluates completed reports and their remediation recommendations.
- The Eval Harness is not inserted after every stage of ordinary customer scanning.
- Pydantic validates structured user input without being misrepresented as a guarantee of detection correctness.
- Ordinary unit, integration, contract, and security tests remain in scope.
- The scanner, policy engine, evidence model, and report generator have clearly defined responsibilities.
- Technical evidence is separated from policy references.
- Remediation quality is an explicit evaluation dimension.
- Evaluation uses curated expected reports and the actual production implementation.
- Baselines and versioned datasets preserve reproducibility.
- Improvements require regression evaluation and appropriate approval.
- Customer artifacts and results remain local by default.
- No default cloud scan storage, automatic customer-data collection, or AI dependency has been introduced.
- Deferred Android and future feature capabilities are not presented as implemented.
- All numerical targets are justified or clearly marked provisional.
- Policy-source claims are verified or explicitly marked for verification.
- The foundational scope describes one achievable end-to-end product rather than a collection of disconnected features.

Correct inconsistencies before completing the document.

## 53. Final Deliverable

Create the complete PRD directly in:

`docs/product/prd.md`

Do not implement application code as part of this task.

After the document is created, provide a concise completion report stating:

- The exact file path.
- The major sections and diagrams included.
- The foundational product scope captured.
- How report-centric evaluation is defined.
- How the improvement pipeline is governed.
- Any important product decisions that remain unresolved.
- Which external sources were verified and which still require verification.

Do not report that the product or its features are implemented merely because the PRD describes them.

**The final deliverable must be a full-fledged Product Requirements Document that establishes what ReviewGuard is, what its foundational release must do, how its Compliance Report is evaluated, how evaluation results improve the product, and how the entire system preserves customer privacy without unnecessary architectural complexity.**status-and-non-goals)
