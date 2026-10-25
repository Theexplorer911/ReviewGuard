# Technical Specification: Policy Engine & Authoritative Catalogs

| Metadata | Value |
|:---|:---|
| **Document Title** | ReviewGuard Policy Engine & Authoritative Catalogs Technical Specification |
| **File Path** | `docs/policy/technical-specification.md` |
| **Status** | Approved — Implementation Ready |
| **Architectural Baseline** | [policy_engine_catalog_architecture.md](file:///C:/Users/mrkun/.gemini/antigravity-ide/brain/8de55af5-45f7-400b-8007-216a47dad5a2/policy_engine_catalog_architecture.md) |
| **Research Baseline** | [policy_engine_source_research.md](file:///C:/Users/mrkun/.gemini/antigravity-ide/brain/8de55af5-45f7-400b-8007-216a47dad5a2/policy_engine_source_research.md) |
| **Target Packages** | `reviewguard.policy`, `reviewguard.domain`, `reviewguard.findings`, `reviewguard.resources.policies` |

---

## 1. Scope and Architectural Objectives

ReviewGuard assesses mobile application binaries and bundles against official app store policies (Apple App Store Review Guidelines, Apple Privacy Manifest Requirements, Google Play Developer Program Policies, Android Permission & Target SDK Frameworks).

This specification details the technical design for the **Policy Engine**, specifically introducing:
1. **Authoritative Reference Catalogs**: Versioned, typed YAML catalogs that represent official platform registries (e.g., Apple Required Reason APIs, Android Dangerous Permissions).
2. **Declarative Rule Schema with Structured References**: Rules referencing catalog entries and allowed values via explicit structured mappings.
3. **Load-Time Resolution Pipeline**: The bundle loader validates catalog references, resolves metadata, and expands allowed value sets into standard domain conditions, keeping the runtime evaluation engine (`engine.py`) 100% pure and agnostic.
4. **Bidirectional Integrity & Build-Time Compilation**: Build-time compilation (`reviewguard bundle compile / check`) and fail-fast runtime verification with SHA-256 digest tracking and typed exceptions (`CatalogReferenceError`).
5. **Catalog Provenance in Findings & Reports**: Enriching findings and Compliance Reports with catalog references, documentation URLs, and allowed reason sets for frontend dashboard inspection.

```
+-----------------------------------------------------------------------------------+
|                                REVIEWGUARD BUNDLE                                 |
|                                                                                   |
|  +---------------------------+             +-----------------------------------+  |
|  |     Authoritative         |             |        Declarative Rules          |  |
|  |       Catalogs            |             |                                   |  |
|  |                           |             |  rule_id: PRIV-IOS-002            |  |
|  |  [ios/required_reasons]   |             |  catalog_ref:                     |  |
|  |  [android/permissions]    |<---refers---|    catalog: ios_required_reasons  |  |
|  |  [ios/guidelines]         |             |    entry: NSPrivacy...Defaults    |  |
|  +---------------------------+             +-----------------------------------+  |
+-----------------------------------------------------------------------------------+
                                         |
                                         |  loader.py (Load-time Resolution & Digest Validation)
                                         v
+-----------------------------------------------------------------------------------+
|                            IMMUTABLE DOMAIN MODELS                                |
|                                                                                   |
|  PolicyBundle(                                                                    |
|    bundle_id, bundle_version, catalogs_digest, rules_digest,                      |
|    catalogs: { catalog_id: Catalog },                                             |
|    rules: (                                                                       |
|      Rule(                                                                        |
|        rule_id="PRIV-IOS-002",                                                    |
|        policy_reference=PolicyReference(authority, document, section, url),       |
|        catalog_ref=CatalogReference(catalog, entry),                              |
|        conditions=( Condition(operator="in", value=["CA92.1", ...]), )           |
|      ), ...                                                                       |
|    )                                                                              |
|  )                                                                                |
+-----------------------------------------------------------------------------------+
                                         |
                                         |  engine.py (Pure Evaluation, Agnostic of Catalogs)
                                         v
+-----------------------------------------------------------------------------------+
|                        RULE EVALUATION RESULTS & FINDINGS                         |
|                                                                                   |
|  Finding(                                                                         |
|    rule_id="PRIV-IOS-002", status="CONFIRMED",                                    |
|    policy_reference=..., catalog_ref=CatalogReference(...),                       |
|    matched_observations=(...), remediation=...                                    |
|  )                                                                                |
+-----------------------------------------------------------------------------------+
```

---

## 2. Directory Hierarchy and Bundle Layout

All catalog files, bundle manifests, and rules live under the canonical resource package: `src/reviewguard/resources/policies/`.

```
src/reviewguard/resources/policies/
├── bundle.yaml                               # Top-level manifest & digests
├── catalogs/
│   ├── ios/
│   │   ├── required_reasons.yaml             # Apple Required Reason API categories & codes
│   │   ├── privacy_manifest.yaml             # Apple Privacy manifest spec & data types
│   │   ├── guidelines.yaml                   # Apple App Store Review Guidelines
│   │   └── usage_descriptions.yaml           # Apple Info.plist NS*UsageDescription keys
│   └── android/
│       ├── permissions.yaml                  # Android Dangerous Permissions registry
│       ├── target_sdk.yaml                   # Google Play Target SDK milestones & deadlines
│       ├── data_safety.yaml                  # Google Data Safety categories & types
│       └── components.yaml                   # Android exported component security specs
└── rules/
    ├── ios/
    │   ├── PRIV-IOS-001.yaml                 # Missing PrivacyInfo.xcprivacy
    │   ├── PRIV-IOS-002.yaml                 # Required Reason API undeclared/invalid
    │   ├── PRIV-IOS-003.yaml                 # Tracking flag true without tracking domains
    │   └── ...
    └── android/
        ├── PERM-AND-001.yaml                 # Dangerous permission without disclosure
        ├── SEC-AND-001.yaml                  # Exported component without permission
        ├── SDK-AND-001.yaml                  # Outdated targetSdkVersion
        └── ...
```

---

## 3. Canonical Domain Models

### 3.1 Base and Polymorphic Catalog Models (`src/reviewguard/policy/catalog.py`)

All models inherit from `reviewguard.domain.models.DomainModel` (`frozen=True`, `extra="forbid"`).

```python
"""Authoritative policy catalog domain models.

Defines the base catalog entry and specialized polymorphic entries for
API reason codes, permissions, target SDK schedules, and platform guidelines.
"""

from __future__ import annotations

from typing import Annotated, Literal, Union
from pydantic import Field, field_validator
from reviewguard.domain.models import DomainModel


# ── Shared Base Entry ──────────────────────────────────────────────────────────

class BaseCatalogEntry(DomainModel):
    """Common metadata shared across all authoritative catalog entries."""
    entry_id: str
    title: str
    authority: Literal["Apple", "Google"]
    document: str
    section: str
    url: str
    summary: str


# ── Specialized Polymorphic Entries ───────────────────────────────────────────

class ReasonCodeItem(DomainModel):
    """A specific approved reason code under a Required Reason API category."""
    code: str
    description: str
    documentation_url: str | None = None


class ApiReasonCatalogEntry(BaseCatalogEntry):
    """Catalog entry for Apple Required Reason API categories."""
    catalog_type: Literal["api_reason"] = "api_reason"
    category_key: str                     # e.g., "NSPrivacyAccessedAPICategoryUserDefaults"
    allowed_reasons: tuple[ReasonCodeItem, ...]

    @field_validator("allowed_reasons")
    @classmethod
    def _non_empty_reasons(cls, v: tuple[ReasonCodeItem, ...]) -> tuple[ReasonCodeItem, ...]:
        if len(v) == 0:
            raise ValueError("allowed_reasons must contain at least one reason item.")
        return v


class PermissionCatalogEntry(BaseCatalogEntry):
    """Catalog entry for Android permissions."""
    catalog_type: Literal["permission"] = "permission"
    permission_name: str                  # e.g., "android.permission.CAMERA"
    protection_level: Literal["dangerous", "normal", "signature", "internal"]
    permission_group: str | None = None
    dangerous: bool = True
    declaration_required: bool = True


class TargetSdkCatalogEntry(BaseCatalogEntry):
    """Catalog entry for Google Play Target API level deadlines."""
    catalog_type: Literal["target_sdk"] = "target_sdk"
    min_target_sdk: int
    enforcement_date: str                 # ISO-8601 date, e.g. "2024-08-31"
    app_type: Literal["new_apps", "updates", "all"]


class GuidelineCatalogEntry(BaseCatalogEntry):
    """Catalog entry for general App Store or Play Store review guidelines."""
    catalog_type: Literal["guideline"] = "guideline"
    severity_guidance: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] | None = None
    scope: str                            # e.g., "privacy", "security", "store_listing"


# Discriminated union for polymorphic catalog entries
CatalogEntry = Annotated[
    Union[
        ApiReasonCatalogEntry,
        PermissionCatalogEntry,
        TargetSdkCatalogEntry,
        GuidelineCatalogEntry,
    ],
    Field(discriminator="catalog_type"),
]


# ── Catalog Container ─────────────────────────────────────────────────────────

class Catalog(DomainModel):
    """A collection of catalog entries sharing a common domain and version."""
    catalog_id: str                       # e.g. "ios_required_reasons"
    catalog_version: str                  # e.g. "1.0.0"
    authority: Literal["Apple", "Google"]
    description: str
    entries: tuple[CatalogEntry, ...]

    def get_entry(self, entry_id: str) -> CatalogEntry | None:
        """Find an entry by its unique entry_id."""
        for entry in self.entries:
            if entry.entry_id == entry_id:
                return entry
        return None
```

### 3.2 Catalog Reference Models (`src/reviewguard/policy/rule.py`)

```python
class CatalogReference(DomainModel):
    """Structured link from a Rule or Finding to an authoritative catalog entry."""
    catalog: str                          # e.g., "ios_required_reasons"
    entry: str                            # e.g., "NSPrivacyAccessedAPICategoryUserDefaults"


class CatalogSourceReference(DomainModel):
    """Specifies a field in a catalog entry to dynamically extract as condition values."""
    catalog: str                          # e.g., "ios_required_reasons"
    entry: str                            # e.g., "NSPrivacyAccessedAPICategoryUserDefaults"
    field: str                            # e.g., "allowed_reasons.code"
```

### 3.3 Rule Model Extension (`src/reviewguard/policy/rule.py`)

The `Rule` domain model preserves `policy_reference` for human-readable audit citations and introduces optional `catalog_ref` for deep provenance:

```python
class Rule(DomainModel):
    """A single declarative compliance rule."""
    rule_id: str
    rule_version: str
    title: str
    platforms: tuple[Literal["ios", "android"], ...]
    min_platform_version: str | None = None
    category: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    confidence: Literal["DEFINITIVE", "PROBABLE", "INDICATIVE"]
    policy_reference: PolicyReference
    catalog_ref: CatalogReference | None = None
    evidence_requirement: Literal["REQUIRED", "BEST_EFFORT", "ADVISORY"]
    conditions: tuple[Union[AnyOfCondition, Condition], ...]
    remediation: Remediation
```

### 3.4 PolicyBundle Model Extension (`src/reviewguard/policy/rule.py`)

The `PolicyBundle` model becomes an atomic, verifiable compilation unit:

```python
class PolicyBundle(DomainModel):
    """An immutable, versioned snapshot of Rules and Catalogs."""
    bundle_id: str
    bundle_version: str
    created_at: str                       # ISO-8601 date, e.g. "2026-10-25"
    catalogs_digest: str | None = None    # SHA-256 over catalogs
    rules_digest: str | None = None       # SHA-256 over rules
    catalogs: tuple[Catalog, ...] = ()
    rules: tuple[Rule, ...]

    def get_catalog(self, catalog_id: str) -> Catalog | None:
        """Find a catalog by its catalog_id."""
        for cat in self.catalogs:
            if cat.catalog_id == catalog_id:
                return cat
        return None
```

---

## 4. Concrete YAML Schemas and Examples

### 4.1 Top-Level Bundle Manifest (`src/reviewguard/resources/policies/bundle.yaml`)

```yaml
bundle_id: "reviewguard-policy-bundle"
bundle_version: "1.0.0"
created_at: "2026-10-25"
catalogs_digest: "sha256:7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069"
rules_digest: "sha256:8d43b2a191e32dcdbe148a1d65dfc2d4b1fa3d677284addd200126d9069a19c5"

catalogs:
  - ios/required_reasons.yaml
  - ios/privacy_manifest.yaml
  - ios/guidelines.yaml
  - android/permissions.yaml
  - android/target_sdk.yaml

rules:
  - ios/PRIV-IOS-001.yaml
  - ios/PRIV-IOS-002.yaml
  - android/PERM-AND-001.yaml
  - android/SDK-AND-001.yaml
```

### 4.2 API Reason Catalog Example (`catalogs/ios/required_reasons.yaml`)

```yaml
catalog_id: "ios_required_reasons"
catalog_version: "1.0.0"
authority: "Apple"
description: "Apple Required Reason API categories and approved reason codes."

entries:
  - catalog_type: "api_reason"
    entry_id: "NSPrivacyAccessedAPICategoryUserDefaults"
    category_key: "NSPrivacyAccessedAPICategoryUserDefaults"
    title: "User Defaults API Usage"
    authority: "Apple"
    document: "Required Reason API Specification"
    section: "User Defaults"
    url: "https://developer.apple.com/documentation/bundleresources/privacy_manifest_files/describing_use_of_required_reason_api"
    summary: "NSUserDefaults APIs access app-specific preferences and require approved reason declaration."
    allowed_reasons:
      - code: "CA92.1"
        description: "Access info from the same app, per documentation."
        documentation_url: "https://developer.apple.com/documentation/bundleresources/privacy_manifest_files/describing_use_of_required_reason_api"
      - code: "1C8F.1"
        description: "Access info to communicate with an app group member."
        documentation_url: "https://developer.apple.com/documentation/bundleresources/privacy_manifest_files/describing_use_of_required_reason_api"

  - catalog_type: "api_reason"
    entry_id: "NSPrivacyAccessedAPICategoryFileTimestamp"
    category_key: "NSPrivacyAccessedAPICategoryFileTimestamp"
    title: "File Timestamp API Usage"
    authority: "Apple"
    document: "Required Reason API Specification"
    section: "File Timestamp"
    url: "https://developer.apple.com/documentation/bundleresources/privacy_manifest_files/describing_use_of_required_reason_api"
    summary: "APIs that access file timestamps require approved reason codes to prevent device fingerprinting."
    allowed_reasons:
      - code: "35F9.1"
        description: "Access timestamps of files inside the app container."
      - code: "C617.1"
        description: "Access timestamps of files inside app groups."
      - code: "3B52.1"
        description: "Access timestamps of files selected or granted by the user."
      - code: "0A2A.1"
        description: "Access timestamps of files to display to the user."
```

### 4.3 Permission Catalog Example (`catalogs/android/permissions.yaml`)

```yaml
catalog_id: "android_permissions"
catalog_version: "1.0.0"
authority: "Google"
description: "Android Dangerous Permissions registry and declaration criteria."

entries:
  - catalog_type: "permission"
    entry_id: "android.permission.CAMERA"
    permission_name: "android.permission.CAMERA"
    title: "Camera Hardware Access"
    authority: "Google"
    document: "Google Play Developer Policy"
    section: "Device and Network Abuse — Permissions"
    url: "https://support.google.com/googleplay/android-developer/answer/9799150"
    summary: "Allows an app to access camera devices. Apps must declare need and request at runtime."
    protection_level: "dangerous"
    permission_group: "CAMERA"
    dangerous: true
    declaration_required: true

  - catalog_type: "permission"
    entry_id: "android.permission.ACCESS_FINE_LOCATION"
    permission_name: "android.permission.ACCESS_FINE_LOCATION"
    title: "Precise Location Access"
    authority: "Google"
    document: "Google Play Developer Policy"
    section: "User Data — Location Data"
    url: "https://support.google.com/googleplay/android-developer/answer/9799150"
    summary: "Access precise location. Requires prominence in-app disclosure and Data Safety declaration."
    protection_level: "dangerous"
    permission_group: "LOCATION"
    dangerous: true
    declaration_required: true
```

### 4.4 Target SDK Catalog Example (`catalogs/android/target_sdk.yaml`)

```yaml
catalog_id: "android_target_sdk"
catalog_version: "1.0.0"
authority: "Google"
description: "Google Play target API level requirements schedule."

entries:
  - catalog_type: "target_sdk"
    entry_id: "TARGET_SDK_2024"
    title: "Google Play Target API Level 2024 Requirement"
    authority: "Google"
    document: "Google Play Developer Policy"
    section: "Target API Level Requirements"
    url: "https://support.google.com/googleplay/android-developer/answer/11926878"
    summary: "Apps must target API level 34 (Android 14) or higher by August 31, 2024 to submit updates."
    min_target_sdk: 34
    enforcement_date: "2024-08-31"
    app_type: "all"
```

### 4.5 Rule YAML with Catalog References (`rules/ios/PRIV-IOS-002.yaml`)

```yaml
rule_id: "PRIV-IOS-002"
rule_version: "1.0.0"
title: "Required Reason API — Undeclared or Invalid UserDefaults Reason Code"
platforms: ["ios"]
category: "privacy_manifest"
severity: "HIGH"
confidence: "DEFINITIVE"

# Structured reference to catalog entry:
# The loader automatically populates authority, document, section, and url if omitted!
catalog_ref:
  catalog: "ios_required_reasons"
  entry: "NSPrivacyAccessedAPICategoryUserDefaults"

evidence_requirement: "REQUIRED"

conditions:
  - observation_kind: "user_defaults_api_used"
    operator: "equals"
    value: true

  # The loader dynamically resolves allowed codes from the catalog and expands into value: [...]
  - observation_kind: "user_defaults_reason_code"
    operator: "in"
    catalog_source:
      catalog: "ios_required_reasons"
      entry: "NSPrivacyAccessedAPICategoryUserDefaults"
      field: "allowed_reasons.code"
    negate: true  # Triggers when declared reason code is NOT in the allowed list

remediation:
  summary: "Add an approved reason code for NSUserDefaults to your PrivacyInfo.xcprivacy manifest."
  steps:
    - "Check all usages of UserDefaults / NSUserDefaults in your app and linked SDKs."
    - "Under NSPrivacyAccessedAPITypes in PrivacyInfo.xcprivacy, add NSPrivacyAccessedAPICategoryUserDefaults."
    - "Supply one of Apple's approved reason codes (e.g., CA92.1)."
  documentation_url: "https://developer.apple.com/documentation/bundleresources/privacy_manifest_files/describing_use_of_required_reason_api"
```

---

## 5. Load-Time Resolution and Compilation Algorithm

### 5.1 Resolution Workflow in `loader.py`

When `load_policy_bundle()` is invoked:

1. **Read & Validate `bundle.yaml`**:
   - Check file size against `_MAX_BUNDLE_MANIFEST_BYTES` (64 KB).
   - Parse YAML via `yaml.safe_load()`.
2. **Digest Verification (Runtime Integrity)**:
   - Compute SHA-256 hash across all catalog files. If `bundle.yaml` specifies `catalogs_digest`, verify match; otherwise raise `BundleManifestInvalidError`.
   - Compute SHA-256 hash across all rule files. If `rules_digest` is specified, verify match.
3. **Parse & Store Catalogs**:
   - For each catalog path listed in `catalogs: [...]`:
     - Safe read with size limit `_MAX_CATALOG_FILE_BYTES` (512 KB).
     - Validate against `Catalog` domain model.
     - Index entries in an in-memory registry: `catalog_map: dict[str, Catalog]`.
4. **Parse & Resolve Rules**:
   - For each rule path listed in `rules: [...]`:
     - Safe read with size limit `_MAX_RULE_FILE_BYTES` (256 KB).
     - **Resolve `catalog_ref`**:
       If `catalog_ref` is present:
       - Validate that `catalog_ref.catalog` exists in `catalog_map`. If not, raise `CatalogNotFoundError`.
       - Validate that `catalog_ref.entry` exists in that catalog. If not, raise `CatalogEntryNotFoundError`.
       - If `policy_reference` is missing in rule YAML, synthesize it from the catalog entry:
         ```python
         policy_reference = PolicyReference(
             authority=entry.authority,
             document=entry.document,
             section=entry.section,
             url=entry.url,
         )
         ```
     - **Resolve `catalog_source` in Conditions**:
       For each condition:
       - If `catalog_source` is specified:
         - Resolve catalog and entry.
         - Traverse `field` path (e.g. `allowed_reasons.code`):
           - If `field == "allowed_reasons.code"`: extract `[r.code for r in entry.allowed_reasons]`.
         - Assign resolved list to `condition.value`.
         - Remove raw `catalog_source` dict from condition payload.
     - Validate resolved rule dict against `Rule` domain model.
     - Pre-compile any `regex_match` patterns.
5. **Return Immutable `PolicyBundle`**:
   - Instantiate `PolicyBundle(catalogs=tuple(catalogs), rules=tuple(rules), ...)` with all pre-resolved, validated structures.

### 5.2 Error Hierarchy (`src/reviewguard/policy/errors.py`)

```python
class CatalogError(BundleLoadError):
    """Base class for errors relating to authoritative catalogs."""
    def __init__(self, code: str, detail: str = "", rule_id: str | None = None) -> None:
        super().__init__(detail, rule_id)
        self.code = code


class CatalogNotFoundError(CatalogError):
    """A referenced catalog ID does not exist in the bundle."""
    def __init__(self, catalog_id: str, rule_id: str | None = None) -> None:
        super().__init__(
            "E_CATALOG_NOT_FOUND",
            f"Catalog '{catalog_id}' was not found in the loaded policy bundle.",
            rule_id=rule_id,
        )


class CatalogEntryNotFoundError(CatalogError):
    """A referenced catalog entry ID does not exist in the catalog."""
    def __init__(self, catalog_id: str, entry_id: str, rule_id: str | None = None) -> None:
        super().__init__(
            "E_CATALOG_ENTRY_NOT_FOUND",
            f"Entry '{entry_id}' was not found in catalog '{catalog_id}'.",
            rule_id=rule_id,
        )


class CatalogReferenceError(CatalogError):
    """A catalog_source field reference is invalid or could not be resolved."""
    def __init__(self, detail: str, rule_id: str | None = None) -> None:
        super().__init__("E_CATALOG_REFERENCE_INVALID", detail, rule_id=rule_id)


class CatalogDigestMismatchError(CatalogError):
    """Catalog content does not match expected SHA-256 digest in bundle.yaml."""
    def __init__(self, expected: str, actual: str) -> None:
        super().__init__(
            "E_CATALOG_DIGEST_MISMATCH",
            f"Catalogs SHA-256 mismatch. Expected {expected}, got {actual}.",
        )
```

---

## 6. Build-Time Validation and Compilation CLI

ReviewGuard provides a dedicated CLI sub-command for bundle maintenance:

```bash
# Verify integrity of rules and catalogs
reviewguard bundle check

# Compile and re-hash digests in bundle.yaml
reviewguard bundle compile
```

### Verification Checks Performed at Build Time:
1. **Schema Completeness**: All catalog entries conform to polymorphic Pydantic models.
2. **Referential Integrity**:
   - Every `catalog_ref` in every rule resolves to a valid entry.
   - Every `catalog_source.field` in every condition resolves to a non-empty list of values.
3. **Orphan & Deprecation Detection**:
   - Warns on catalog entries that are never referenced by any rule.
   - Rejects rules targeting deprecated reason codes without explicit exemption flags.
4. **Digest Calculation**:
   - Canonicalizes YAML formatting and computes SHA-256 over all catalog files and rule files.
   - Updates `catalogs_digest` and `rules_digest` in `bundle.yaml`.

---

## 7. Findings & Compliance Report Integration

### 7.1 Finding Model Update (`src/reviewguard/domain/models.py`)

A finding produced from an evaluated rule retains catalog provenance:

```python
class Finding(DomainModel):
    """Canonical compliance finding linking observations to policy rules."""
    finding_id: str
    rule_id: str
    rule_version: str
    status: Literal["CONFIRMED", "POTENTIAL", "CLEARED"]
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    title: str
    policy_reference: PolicyReference
    catalog_ref: CatalogReference | None = None  # Provenance link
    evidence_status: EvidenceStatus
    matched_observations: tuple[str, ...]
    coverage_gaps: tuple[str, ...]
    remediation: Remediation
```

### 7.2 UI Dashboard Presentation

When displaying a finding in the dashboard:
1. **Authoritative Citation Header**: Shows Authority badge ("Apple" or "Google"), Document, Section, and link to official docs.
2. **Catalog Metadata Card**: If `catalog_ref` is present, the frontend queries the catalog definition embedded in the report:
   - Displays the official rationale/purpose.
   - In cases of invalid reason codes (e.g., `PRIV-IOS-002`), presents an interactive **"Permitted Reason Codes" table** showing code, official description, and Xcode usage example.

---

## 8. Rollout Plan and Candidate Rule Phasing

Based on the 28 rule candidates identified in [policy_engine_source_research.md](file:///C:/Users/mrkun/.gemini/antigravity-ide/brain/8de55af5-45f7-400b-8007-216a47dad5a2/policy_engine_source_research.md), implementation is phased by scanner extraction readiness:

### Phase 1: iOS Privacy Manifests & Required Reasons (Immediate)
*Targeting active evaluation dataset `ios_privacy_v1.yaml`.*

| Rule ID | Title | Catalog Source | Severity |
|:---|:---|:---|:---|
| `PRIV-IOS-001` | Missing PrivacyInfo.xcprivacy | `ios_guidelines:5.1.2` | HIGH |
| `PRIV-IOS-002` | Undeclared/Invalid UserDefaults Reason Code | `ios_required_reasons:UserDefaults` | HIGH |
| `PRIV-IOS-003` | Tracking Flag True Without Tracking Domains | `ios_privacy_manifest:NSPrivacyTracking` | HIGH |
| `PRIV-IOS-004` | Tracking Domains Present Without ATT Usage Description | `ios_guidelines:5.1.2(ii)` | CRITICAL |
| `PRIV-IOS-005` | Undeclared File Timestamp Reason Code | `ios_required_reasons:FileTimestamp` | HIGH |
| `PRIV-IOS-006` | Undeclared System Boot Time Reason Code | `ios_required_reasons:SystemBootTime` | HIGH |
| `PRIV-IOS-007` | Undeclared Disk Space Reason Code | `ios_required_reasons:DiskSpace` | HIGH |
| `PRIV-IOS-008` | Undeclared Active Keyboards Reason Code | `ios_required_reasons:ActiveKeyboards` | MEDIUM |
| `PRIV-IOS-009` | Missing Camera Purpose String | `ios_usage_descriptions:NSCamera` | HIGH |
| `PRIV-IOS-010` | Missing Location Purpose String | `ios_usage_descriptions:NSLocation` | CRITICAL |

### Phase 2: Android Core Manifest & Security (Next)
*Targeting `AndroidManifest.xml` static extraction.*

| Rule ID | Title | Catalog Source | Severity |
|:---|:---|:---|:---|
| `SDK-AND-001` | Outdated targetSdkVersion (< 34) | `android_target_sdk:TARGET_SDK_2024` | HIGH |
| `SEC-AND-001` | Exported Activity Without Permission Protection | `android_components:exported_activity` | HIGH |
| `SEC-AND-002` | Exported Service Without Permission Protection | `android_components:exported_service` | CRITICAL |
| `SEC-AND-003` | Exported BroadcastReceiver with Sensitive Action | `android_components:exported_receiver` | HIGH |
| `PERM-AND-001` | Dangerous Permission Declared (Camera) | `android_permissions:CAMERA` | MEDIUM |
| `PERM-AND-002` | Dangerous Permission Declared (Fine Location) | `android_permissions:ACCESS_FINE_LOCATION` | HIGH |
| `PERM-AND-003` | Dangerous Permission Declared (Read Contacts) | `android_permissions:READ_CONTACTS` | MEDIUM |
| `SEC-AND-004` | Application Debuggable in Production Build | `android_components:debuggable` | CRITICAL |
| `SEC-AND-005` | Cleartext Network Traffic Permitted | `android_components:cleartext_traffic` | HIGH |

### Phase 3: Deep Binary Analysis & SDK Signatures (Future)
*Targeting Mach-O symbol analysis and DEX bytecode inspection.*

| Rule ID | Title | Catalog Source | Severity |
|:---|:---|:---|:---|
| `SEC-IOS-001` | Non-Public Private API Usage | `ios_guidelines:2.5.1` | CRITICAL |
| `PRIV-IOS-011` | Privacy-Impacting Third-Party SDK Missing Signature | `ios_guidelines:5.1.2` | HIGH |
| `PRIV-IOS-012` | Third-Party SDK Missing Nested Privacy Manifest | `ios_guidelines:5.1.2` | HIGH |
| `PERM-AND-004` | Accessibility Service Declared Without Justification | `android_permissions:BIND_ACCESSIBILITY_SERVICE` | CRITICAL |

---

## 9. Verification & Acceptance Criteria

1. **Schema Validation**:
   - `Catalog`, `BaseCatalogEntry`, and polymorphic specializations validate with `pydantic.ValidationError` on malformed inputs (`tests/unit/policy/test_catalog.py`).
2. **Reference Resolution**:
   - `load_policy_bundle()` properly extracts allowed code lists from catalog entries into condition values.
   - Missing catalogs or entries raise `CatalogNotFoundError` or `CatalogEntryNotFoundError` with exact identifiers.
3. **Purity Isolation**:
   - `reviewguard.policy.engine` has zero imports from `reviewguard.policy.catalog` or `reviewguard.policy.loader`.
4. **Eval Harness Conformance**:
   - All tests in `tests/unit/policy/test_loader.py` and evaluation cases in `evaluation/datasets/ios_privacy_v1.yaml` pass without regression.
5. **Digest Check**:
   - `reviewguard bundle check` verifies catalog and rule SHA-256 digests and fails on tampered files.
