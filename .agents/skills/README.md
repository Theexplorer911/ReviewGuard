# ReviewGuard Agent Skills System

This directory houses the role-specific skills and operational protocols for AI coding agents contributing to **ReviewGuard**. These skills prevent architectural drift, maintain strict privacy and safety boundaries, and enforce deterministic compliance analysis standards across all repository components.

---

## 1. Role Ownership Matrix

| Repository / Lifecycle Area | Primary Owner | Supporting Roles |
|---|---|---|
| **Product requirements, scope & acceptance criteria** | `product-manager` | All roles |
| **Component boundaries & architectural decision records (ADRs)** | `software-architect` | `backend-engineer`, `frontend-engineer`, `security-engineer` |
| **Scanner ingestion, extraction & policy evaluation engine** | `backend-engineer` | `software-architect`, `security-engineer` |
| **Canonical Pydantic input models & report JSON schemas** | `backend-engineer` | `software-architect`, `frontend-engineer` |
| **User interface, scan workflows & report presentation** | `frontend-engineer` | `backend-engineer`, `product-manager` |
| **Threat modeling, archive safety & zero-leak isolation** | `security-engineer` | All engineering roles |
| **Packaging, local installation, CI workflows & release builds** | `deployment-engineer` | `backend-engineer`, `security-engineer`, `software-architect` |
| **Evaluation datasets, case curation & report quality rules** | `product-manager` | `backend-engineer`, `software-architect` |
| **Eval Harness runner, comparator & metrics implementation** | `backend-engineer` | `software-architect`, `security-engineer` |
| **Release approval gating & regression verification** | `product-manager` | `software-architect`, `security-engineer`, `deployment-engineer` |

---

## 2. Agent Skill Selection Protocol

Before modifying any file, an agent **MUST**:
1. Read the universal constraints in [reviewguard-context.md](file:///c:/Users/mrkun/Documents/ReviewGuard/.agents/skills/shared/reviewguard-context.md).
2. Identify the primary ownership domain of the assigned task from the matrix above.
3. Activate and adhere to the primary role's `SKILL.md`.
4. Consult supporting skills when the task touches cross-cutting boundaries:
   - UI modifying data contracts $\longrightarrow$ consult `backend-engineer` schema definitions.
   - Scanner modifying extraction or temporary files $\longrightarrow$ consult `security-engineer` archive safety.
   - Introducing new dependencies or package layers $\longrightarrow$ consult `software-architect`.
   - Modifying CI, release scripts, or builds $\longrightarrow$ consult `deployment-engineer`.
   - Adjusting acceptance criteria or rule scope $\longrightarrow$ consult `product-manager`.

---

## 3. Conflict Resolution Order of Authority

When requirements, instructions, or implementation patterns appear to conflict, agents **MUST** apply the following precedence hierarchy:

1. **System, Platform, and Repository Security Constraints** (air-gap, zero exfiltration, archive safety).
2. **Explicit Product-Owner Directives and the Approved PRD** ([docs/product/prd.md](file:///c:/Users/mrkun/Documents/ReviewGuard/docs/product/prd.md)).
3. **Accepted Architecture Decisions & Canonical Schemas** (unidirectional dependencies, Pydantic boundaries).
4. **Shared ReviewGuard Context** ([shared/reviewguard-context.md](file:///c:/Users/mrkun/Documents/ReviewGuard/.agents/skills/shared/reviewguard-context.md)).
5. **Role-Specific Skill Directives** (`SKILL.md`).
6. **Local Implementation Preferences & Code Style**.

*If a genuine contradiction exists between high-precedence items, agents MUST NOT invent an unverified compromise. They must pause, explain the conflict, and request escalation.*

---

## 4. Repository Inspection & Minimal Change Protocol

- **Verify Before Modifying:** Never assume a file, class, interface, or dependency exists because it was described in a plan. Inspect the actual codebase first.
- **Surgical Changes:** Implement the smallest viable, robust change that satisfies the assigned task. Avoid drive-by refactoring, decorative abstractions, or changing unrelated files.
- **Maintain Boundary Integrity:** Place logic strictly in its owning module (e.g., scanner logic belongs in `src/reviewguard/scanning/`, never in `src/reviewguard/reporting/`).

---

## 5. Testing & Verification Rules

Every task must be verified with appropriate, targeted validation:
- **Unit & Integration:** Run `pytest tests/unit/` and `pytest tests/integration/` for component-level changes.
- **Contract & Schemas:** Run `pytest tests/contract/` when altering Pydantic models or JSON schemas.
- **Security & Air-Gap:** Run `pytest tests/security/` when modifying archive extraction, file reading, or network bindings.
- **Report & Policy Quality:** For changes affecting observation extraction, rule evaluation, finding construction, or remediation, execute the relevant **Eval Harness** cases and confirm zero regressions against the frozen baseline.

---

## 6. Stop and Escalate Protocol

An agent **MUST IMMEDIATELY PAUSE** and escalate to the human maintainer when:
1. The request asks for cloud backend integration, remote data uploads, telemetry, or external scan services.
2. The request suggests adding LLMs, AI copilot features, AI evaluation judges, or model training into the foundational engine.
3. An archive ingestion path lacks defenses against ZIP slip, path traversal, or resource exhaustion.
4. An active policy rule lacks an authoritative Apple or Google documentation citation.
5. A proposed change causes an unresolvable regression in the Eval Harness benchmark suite.
6. The request requires breaking a canonical Pydantic model or report schema contract without cross-role consensus.
7. User feedback is presented as automatic ground truth to alter production rules without review.
