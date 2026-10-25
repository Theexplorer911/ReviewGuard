# Declarative Rule Lifecycle & Versioning

> [!NOTE]
> For the complete technical specification of the Policy Engine and Authoritative Catalogs, see [technical-specification.md](file:///c:/Users/mrkun/Documents/ReviewGuard/docs/policy/technical-specification.md).

ReviewGuard enforces compliance rules through declarative, versioned YAML files backed by official platform reference catalogs. This document defines the lifecycle, authoring standards, and versioning rules governing all policy assets.

---

## 1. Rule Lifecycle Stages

```
   +-----------------------------------------------------------+
   | 1. Authoring                                              |
   | - Link to CatalogEntry (Apple / Google canonical docs)    |
   | - Define conditions with finite operators                 |
   +-----------------------------------------------------------+
                                 |
                                 v
   +-----------------------------------------------------------+
   | 2. Build-Time Validation & Compilation                    |
   | - Validate schemas (extra="forbid")                       |
   | - Resolve bidirectional references                        |
   | - Compute SHA-256 digests (`reviewguard bundle compile`)  |
   +-----------------------------------------------------------+
                                 |
                                 v
   +-----------------------------------------------------------+
   | 3. Load-Time Resolution (Runtime Ingestion)               |
   | - Verify bundle digests                                   |
   | - Expand dynamic catalog lists into Condition values      |
   | - Retain catalog provenance for UI inspection             |
   +-----------------------------------------------------------+
                                 |
                                 v
   +-----------------------------------------------------------+
   | 4. Deterministic Evaluation                               |
   | - Evaluate observations without network or side-effects   |
   | - Classify evidence completeness (SUFFICIENT/PARTIAL)     |
   | - Produce canonical Findings                              |
   +-----------------------------------------------------------+
```

---

## 2. Versioning Semantics

1. **Rule Version (`rule_version`)**:
   - `MAJOR`: Breaking change in condition semantics or evidence requirements.
   - `MINOR`: Broadened or narrowed condition values (e.g. adding newly allowed reason codes).
   - `PATCH`: Documentation, remediation step clarifications, or URL updates.

2. **Policy Bundle Version (`bundle_version`)**:
   - Bundles are immutable, versioned snapshots tracking both rules and catalogs.
   - Any modification to a catalog or rule requires compiling a new bundle version with updated SHA-256 digests.
