# Architectural Blueprint: Policy Engine Authoritative Catalogs & Rules

> [!NOTE]
> This blueprint documents the decisions established during the `/grill-me` session regarding the storage, representation, and usage of authoritative sources from [policy_engine_source_research.md](file:///C:/Users/mrkun/.gemini/antigravity-ide/brain/8de55af5-45f7-400b-8007-216a47dad5a2/policy_engine_source_research.md).

---

## 1. Executive Summary & Design Decisions

| Decision Area | Selected Approach | Rationale |
|:---|:---|:---|
| **Storage Architecture** | **Centralized Reference Catalog + Declarative YAML Rules** | Single source of truth for platform specifications; rules reference catalog entries by stable ID. |
| **Packaging & Versioning** | **Co-located in Policy Bundle (`catalogs/`)** | Atomic packaging with `bundle_version`, deterministic cryptographic digest, air-gapped zero-leak operation. |
| **Execution Model** | **Load-Time Resolution in `loader.py`** | `engine.py` remains 100% pure and agnostic, evaluating standard `Condition` models. |
| **Catalog File Organization** | **Domain-Partitioned Catalogs** | Partitioned by platform and topic (`catalogs/ios/required_reasons.yaml`, etc.) for clean diffing and maintainability. |
| **Rule Reference Syntax** | **Structured YAML Mapping** | Typed mapping `{ catalog: "...", entry: "...", field: "..." }` eliminates string parsing ambiguities and supports strict schema validation. |
| **Provenance & Reporting** | **Retain Catalog Provenance on `Rule` & `Finding`** | `policy_reference` populated from catalog; `catalog_ref` retained so the UI dashboard can display allowed codes and full rationale. |
| **Validation Pipeline** | **Build-time Compilation + Fail-Fast Runtime Validation** | Build-time bundle compilation/linting in CI + runtime integrity check raising typed `CatalogReferenceError`. No silent fallbacks. |
| **Domain Schema Design** | **Polymorphic Schemas on Base `CatalogEntry`** | Common base model (id, title, authority, doc, url, summary) extended by specialized models (`ApiReasonCatalogEntry`, `PermissionCatalogEntry`, etc.). |
| **Rollout Strategy** | **Vertical Slice by Scanner Readiness** | Phase 1: iOS Privacy Manifest & Required Reasons (aligned with active evaluation dataset), followed by Android Manifest, then deep symbol rules. |

---

## 2. Directory Layout in Policy Bundle

```
src/reviewguard/resources/policies/
├── bundle.yaml                          # Bundle metadata, version, rule list, catalog list, digest
├── catalogs/
│   ├── ios/
│   │   ├── required_reasons.yaml        # NSPrivacyAccessedAPITypes categories & approved reason codes
│   │   ├── privacy_manifest.yaml        # NSPrivacyTracking, NSPrivacyCollectedDataTypes specs
│   │   ├── guidelines.yaml              # App Store Review Guidelines (5.1 Privacy, 2.5 Software)
│   │   └── usage_descriptions.yaml      # NS*UsageDescription sensitive keys
│   └── android/
│       ├── permissions.yaml             # Dangerous permissions registry & protection levels
│       ├── target_sdk.yaml              # Google Play targetSdkVersion enforcement deadlines
│       ├── data_safety.yaml             # Google Data Safety categories & collection purposes
│       └── components.yaml              # Exported component & intent-filter rules
└── rules/
    ├── ios/
    │   ├── PRIV-IOS-001.yaml            # Missing privacy manifest
    │   ├── PRIV-IOS-002.yaml            # Required reason API undeclared
    │   └── ...
    └── android/
        ├── PERM-AND-001.yaml            # Dangerous permission missing justification
        ├── SEC-AND-001.yaml             # Unprotected exported component
        └── ...
```

---

## 3. Catalog Domain Schemas (`src/reviewguard/policy/catalog.py`)

### 3.1 Base Model (Shared Fields)

```python
class BaseCatalogEntry(DomainModel):
    """Base model for all authoritative catalog entries — zero duplicate boilerplate."""
    entry_id: str
    title: str
    authority: Literal["Apple", "Google"]
    document: str
    section: str
    url: str
    summary: str
```

### 3.2 Polymorphic Specializations

```python
class ReasonCodeItem(DomainModel):
    code: str
    description: str
    documentation_url: str | None = None

class ApiReasonCatalogEntry(BaseCatalogEntry):
    catalog_type: Literal["api_reason"] = "api_reason"
    category_key: str                     # e.g. "NSPrivacyAccessedAPICategoryUserDefaults"
    allowed_reasons: tuple[ReasonCodeItem, ...]

class PermissionCatalogEntry(BaseCatalogEntry):
    catalog_type: Literal["permission"] = "permission"
    permission_name: str                  # e.g. "android.permission.CAMERA"
    protection_level: str                 # "dangerous", "normal", "signature"
    permission_group: str | None = None
    dangerous: bool = True

class TargetSdkCatalogEntry(BaseCatalogEntry):
    catalog_type: Literal["target_sdk"] = "target_sdk"
    min_target_sdk: int
    enforcement_date: str                 # ISO-8601 date, e.g. "2024-08-31"
    app_type: Literal["new_apps", "updates", "all"]

class GuidelineCatalogEntry(BaseCatalogEntry):
    catalog_type: Literal["guideline"] = "guideline"
    severity_guidance: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] | None = None
    scope: str
```

---

## 4. Rule YAML Reference Syntax

Rules reference catalog entries using structured mappings. The loader resolves the citation metadata and expands condition values at load time.

```yaml
rule_id: "PRIV-IOS-002"
rule_version: "1.0.0"
title: "Required Reason API — Unapproved or Missing Reason Code for UserDefaults"
platforms: ["ios"]
category: "privacy_manifest"
severity: "HIGH"
confidence: "DEFINITIVE"

# Structured catalog reference:
# Loader automatically populates authority, document, section, url from catalog
catalog_ref:
  catalog: "ios_required_reasons"
  entry: "NSPrivacyAccessedAPICategoryUserDefaults"

evidence_requirement: "REQUIRED"

conditions:
  - observation_kind: "user_defaults_api_used"
    operator: "equals"
    value: true

  # Loader expands allowed_reasons.code list from the catalog entry into Condition.value
  - observation_kind: "user_defaults_reason_code"
    operator: "in"
    catalog_source:
      catalog: "ios_required_reasons"
      entry: "NSPrivacyAccessedAPICategoryUserDefaults"
      field: "allowed_reasons.code"
    negate: true  # Triggers if declared code is NOT in the allowed catalog list

remediation:
  summary: "Declare an approved reason code for UserDefaults in PrivacyInfo.xcprivacy."
  steps:
    - "Inspect usage of NSUserDefaults in your application and dependencies."
    - "Add the appropriate reason code under NSPrivacyAccessedAPITypes in PrivacyInfo.xcprivacy."
  documentation_url: "https://developer.apple.com/documentation/bundleresources/privacy_manifest_files/describing_use_of_required_reason_api"
```

---

## 5. Build-Time and Runtime Validation Pipeline

### 5.1 Build-Time (`reviewguard bundle compile / check`)
- Validates all catalog schemas against Pydantic models.
- Validates bidirectional integrity:
  - Every `catalog_ref` and `catalog_source` in rules must resolve to an existing catalog, entry, and field.
  - Detects orphan entries or deprecations with warnings.
- Computes SHA-256 digests over `catalogs/` and `rules/`, writing `catalogs_digest` and `rules_digest` into `bundle.yaml`.
- Fails CI with a non-zero exit code if any required reference is missing or malformed.

### 5.2 Runtime (`loader.py`)
- Verifies bundle and catalog digests.
- If a rule contains an unresolved or broken reference, immediately raises `CatalogReferenceError(rule_id=..., catalog_id=..., entry_id=..., reason=...)`.
- Expands catalog sets into standard `Condition` models.
- Leaves `engine.py` completely pure and isolated.

---

## 6. Implementation Rollout Plan

1. **Step 1: Domain Models & Catalogs Schema**
   - Add `src/reviewguard/policy/catalog.py` with `BaseCatalogEntry` and polymorphic types.
   - Update `PolicyBundle` and `Rule` models to store `catalog_ref`.
2. **Step 2: iOS Catalogs Authoring**
   - Populate `catalogs/ios/required_reasons.yaml`, `privacy_manifest.yaml`, and `guidelines.yaml` from research artifact.
3. **Step 3: Loader Resolution & Reference Validation**
   - Update `src/reviewguard/policy/loader.py` to parse catalogs, resolve structured `catalog_ref`, expand condition values, and raise `CatalogReferenceError`.
4. **Step 4: Align with Evaluation Dataset**
   - Verify against `evaluation/datasets/ios_privacy_v1.yaml` with passing test suites.
5. **Step 5: Bundle Compilation & Integrity CLI**
   - Add bundle check/compile CLI commands and unit tests for valid, missing, and malformed catalog references.
6. **Step 6: Phase 2 Android Catalogs & Rules**
   - Add `catalogs/android/` and Android manifest rules.
