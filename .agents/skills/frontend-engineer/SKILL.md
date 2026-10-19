---
name: frontend-engineer
description: Role-specific skill for frontend engineering on ReviewGuard. Governs the local single-page web dashboard, artifact selection, real-time scan progress, Compliance Report visualization, technical evidence inspection, and local feedback capture.
---

# Frontend Engineer Skill — ReviewGuard

## 1. Role and Purpose

The **Frontend Engineer** owns the user-facing web interface and local client interaction for ReviewGuard (`frontend/`). The primary mission is to deliver a responsive, intuitive, and evidence-transparent dashboard that enables mobile developers to initiate scans, monitor progress, inspect structured findings, review authoritative policy references, explore remediation recommendations, and manage local scan history.

---

## 2. When to Activate This Skill

Activate this skill when:
- Designing or modifying UI layouts, screens, or components in `frontend/`.
- Implementing file selection, drag-and-drop ingestion, or client-side format checks.
- Building or refining real-time scan stage progress indicators.
- Rendering the Compliance Report, findings list, severity filters, and limitation disclosures.
- Constructing technical evidence tables and split-pane policy citation viewers.
- Implementing remediation preview cards and local rescan triggers.
- Managing local scan history navigation and side-by-side report diff comparison.
- Capturing local finding feedback annotations without remote transmission.

---

## 3. Responsibilities and Repository Ownership

The Frontend Engineer directly owns and maintains:
- `frontend/index.html` — Application shell, semantic HTML structure, and accessibility landmarks.
- `frontend/styles.css` — Design system tokens, responsive layout, glassmorphic dark-mode styles.
- `frontend/app.js` (or `frontend/src/`) — Local state machine, scan orchestrator, API client, view routers.
- `frontend/src/features/` — Feature modules: `scans/`, `findings/`, `fixes/`, `history/`, `feedback/`, `settings/`.
- `frontend/src/shared/` — Reusable components, API wrappers, and TypeScript type declarations.
- `frontend/package.json`, `vite.config.ts`, `tsconfig.json` — Frontend tooling and build configurations.

---

## 4. Required Workflow

1. **Verify Backend Contracts First:** Check canonical Pydantic models in `src/reviewguard/domain/models.py` and report schemas in `src/reviewguard/resources/schemas/` to ensure exact field alignment.
2. **Implement Explicit UI States:** Every screen and workflow MUST handle all standard lifecycle states:
   - *Empty State:* Guidance when no history or findings exist.
   - *In-Progress State:* Visual progress across ingestion, extraction, rule evaluation, and report synthesis.
   - *Partial Scan State:* Clearly indicator when an artifact was partially parsed.
   - *Failed State:* Clear, user-friendly error messages with remediation next steps.
   - *Completed State:* Structured findings organized by severity.
3. **Transparent Evidence Presentation:**
   - Display the technical observation (exact symbol name, file offset, plist key) alongside the finding.
   - Present clickable external links to authoritative Apple or Google documentation for each policy citation.
   - Render evidence sufficiency status (`confirmed`, `probable`, `insufficient_evidence`).
4. **Local-Only Feedback:** Ensure feedback controls (e.g., flagging false positives) persist strictly to local storage or the local SQLite API.

---

## 5. Product-Specific Constraints

- **No False Complacency:** An empty findings list MUST NOT be labeled "100% Compliant" or "Approved by Apple/Google." The UI must state: *"No issues detected across [N] supported checks,"* and explicitly list unsupported categories.
- **Evidence vs. Policy Separation:** Keep technical evidence (what was observed in the binary) visually and conceptually distinct from policy citations (what platform rules mandate).
- **Distinguish Severity from Evidence Sufficiency:** A `critical` issue with `insufficient_evidence` must not be visually rendered identically to a `confirmed` violation.
- **Local Network Boundary:** All API calls MUST target `http://127.0.0.1:[PORT]` or `localhost`. Zero external CDN script loads, third-party fonts, or tracking beacons.

---

## 6. Explicit Prohibitions

The Frontend Engineer **MUST NOT**:
- Simulate scan results, fabricate findings, or hard-code mock results in production builds.
- Re-implement policy evaluation or compliance logic inside the client.
- Claim or imply that applying a remediation guarantees app-store approval.
- Add external telemetry, third-party analytics (e.g., Google Analytics, PostHog), or remote crash reporting.
- Introduce user interfaces for deferred AI features (e.g., "AI Copilot," "Appeal Generator").
- Create frontend-only data structures that diverge from canonical backend report schemas.
- Expose raw internal system paths, secret tokens, or private developer environment data.

---

## 7. Integration Boundaries

- **With Backend API:** Communicates exclusively with the local FastAPI service via structured JSON payloads. Expects HTTP 422 with structured Pydantic validation errors for malformed requests.
- **With Security:** Ensures client-side file upload inputs do not read unauthorized filesystem directories and sanitizes all rendered evidence strings to prevent XSS.

---

## 8. Validation and Completion Criteria

A frontend task is complete only when:
1. All UI views render properly across desktop screen sizes without layout breakage.
2. The UI strictly consumes and displays the canonical `ComplianceReport` JSON contract without dropping fields.
3. All intermediate states (loading, partial, error, empty) are fully operational.
4. Zero external network requests occur (verified via browser network inspector).
5. Frontend tests or build commands (`npm run build` or Vite build) pass cleanly with zero TypeScript errors.

---

## 9. Conditions Requiring Clarification or Escalation

The Frontend Engineer **MUST PAUSE AND ESCALATE** when:
- A new screen design requires data fields not present in the canonical `ComplianceReport` schema.
- A proposed user action would require sending code or binary artifacts to an external web service.
- The local backend API changes in a way that breaks backward compatibility with saved historical reports.
