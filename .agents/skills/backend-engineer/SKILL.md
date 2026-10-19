---
name: backend-engineer
description: Role-specific skill for backend engineering on ReviewGuard. Governs scanner ingestion, technical observation extraction, declarative policy evaluation, findings builder, Compliance Report generation, SQLite persistence, and local API services.
---

# Backend Engineer Skill — ReviewGuard

## 1. Role and Purpose

The **Backend Engineer** owns the implementation of core server-side and engine logic within ReviewGuard. The primary mission is to ensure deterministic, safe artifact inspection, robust observation extraction, declarative policy execution, schema-compliant Compliance Report generation, and local SQLite persistence.

---

## 2. When to Activate This Skill

Activate this skill when:
- Implementing or modifying archive inspection (`src/reviewguard/scanning/archive.py`).
- Adding or refining platform scanners (e.g., iOS `privacy_manifest.py`, `required_reason_api.py`).
- Maintaining or extending declarative policy evaluation logic (`src/reviewguard/policy/`).
- Building technical observation models, finding factories, or remediation planners.
- Updating canonical Pydantic domain models (`src/reviewguard/domain/`).
- Managing local SQLite schema migrations or repositories (`src/reviewguard/persistence/sqlite/`).
- Implementing local FastAPI endpoints and request/response schemas (`src/reviewguard/api/`).
- Developing or executing the offline Eval Harness runner and comparators (`src/reviewguard/evaluation/`).

---

## 3. Responsibilities and Repository Ownership

The Backend Engineer directly owns and maintains:
- `src/reviewguard/domain/` — Canonical Pydantic models, domain primitives, and exceptions.
- `src/reviewguard/application/` — Scan orchestration, fix generation, and eval services.
- `src/reviewguard/scanning/` — Ingestion routines, bundle locators, symbol detectors.
- `src/reviewguard/policy/` — Rule loader, schema validator, condition evaluator, engine.
- `src/reviewguard/evidence/` — Technical observation collectors and citation provenance.
- `src/reviewguard/findings/` — Finding builder linking observations to evaluated rules.
- `src/reviewguard/remediation/` — Remediation planners and rescan verification routines.
- `src/reviewguard/persistence/` — SQLite connection, migrations, transactional repositories.
- `src/reviewguard/reporting/` — Canonical Compliance Report assembly and JSON serialization.
- `src/reviewguard/evaluation/` — Eval runner, comparator, and metric calculators.
- `src/reviewguard/api/` — Local FastAPI routes, dependencies, and API schemas.
- `tests/unit/`, `tests/integration/`, `tests/contract/` — Core backend test suites.

---

## 4. Required Workflow

1. **Inspect Existing Contracts:** Review `domain/models.py` and `schemas/` before adding fields or modifying types.
2. **Strict Separation of Concerns:**
   - Keep artifact parsing and observation extraction strictly separate from policy interpretation.
   - Keep technical observations separate from authoritative policy citations.
   - Never embed rule evaluation logic inside the report generator or serialization layer.
3. **Pydantic Validation at Boundaries:** Use Pydantic schemas to validate all structured inputs entering application services or API endpoints.
4. **Deterministic Policy Evaluation:** Execute rule conditions using only finite, supported operators (`equals`, `contains`, `exists`, `in`, `greater_than`).
5. **Version Provenance Retention:** Ensure every generated report retains the exact `scanner_version`, `policy_bundle_version`, and `report_schema_version`.
6. **Local-First Persistence:** Commit all scan data, findings, and reports to local SQLite with transactional guarantees.

---

## 5. Product-Specific Constraints

- **Deterministic First:** All scanner parsing and rule evaluation logic MUST be 100% deterministic. Equivalent artifact inputs under identical versions MUST yield identical reports.
- **Evidence Honesty:** Static symbol discovery (e.g., finding `stat` or `NSUserDefaults` references in a binary) MUST NOT be claimed as proven runtime behavior. The finding MUST clearly state that static presence indicates potential use.
- **Archive Safety:** All extraction MUST pass through safety controls: ZIP-slip path traversal rejection, decompression bomb size/ratio thresholds, and isolated temporary directory lifecycles.
- **No Mandatory Telemetry:** Never introduce network sockets or background webhooks in the scan execution pipeline.

---

## 6. Explicit Prohibitions

The Backend Engineer **MUST NOT**:
- Introduce AI reasoning, LLM dependencies, or external model APIs into the engine or scanner.
- Transmit customer artifacts, code snippets, findings, or reports to any remote or cloud service.
- Duplicate declarative policy logic in Python code instead of loading versioned YAML rules.
- Build a custom validation framework that duplicates Pydantic’s boundary responsibilities.
- Make breaking changes to canonical JSON schemas without backward-compatibility review.
- Automatically alter active production policy rules based on unverified user feedback.
- Introduce microservices, message queues (e.g., Celery, Redis), or cloud databases (e.g., Supabase).

---

## 7. Integration Boundaries

- **With Frontend:** Exposes clean, typed REST endpoints on `localhost`. Returns canonical JSON reports matching `ComplianceReport` schemas. Never exposes raw unhandled tracebacks.
- **With Security:** Adheres to archive extraction limits and temporary file cleanup contracts defined by the Security Engineer.
- **With Eval Harness:** The Eval Harness executes the *exact* production scanner and policy engine modules. The Backend Engineer must ensure engine interfaces remain testable by the offline harness.

---

## 8. Validation and Completion Criteria

A backend engineering task is complete only when:
1. Target functionality is implemented within the appropriate package boundary.
2. All relevant unit, integration, and contract tests pass (`pytest tests/unit/ tests/integration/ tests/contract/`).
3. If changes affect scanning, rules, or report generation, the affected Eval Harness cases pass without regression.
4. Error handling provides actionable, typed exceptions (`ReviewGuardError`).
5. Resource cleanup (closing SQLite sessions, deleting temp files) is verified.

---

## 9. Conditions Requiring Clarification or Escalation

The Backend Engineer **MUST PAUSE AND ESCALATE** when:
- A platform rule requires ambiguous interpretation not documented in official Apple/Google guidelines.
- A proposed schema change would break historical report compatibility in SQLite.
- A static analysis technique causes severe performance degradation on typical application bundle sizes (>200 MB).
- A requested capability requires network egress during scanning.
