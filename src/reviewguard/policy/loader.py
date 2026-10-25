"""Safe YAML bundle loader with Authoritative Catalog resolution.

Responsibilities:
  - Read bundle.yaml manifest (size-limited).
  - Resolve and load authoritative catalog YAML files (size-limited).
  - Verify cryptographic SHA-256 digests if declared in bundle.yaml.
  - Resolve and read individual rule YAML files (size-limited).
  - Resolve structured catalog references and expand catalog_source values into rule conditions.
  - Validate all raw dicts against Pydantic models (extra="forbid").
  - Pre-compile regex_match patterns for all loaded rules.
  - Return an immutable PolicyBundle containing catalogs and resolved rules.

Security rules:
  - yaml.safe_load() only — never yaml.load().
  - File paths are resolved relative to the canonical policy resources directory.
  - User-supplied paths are NOT accepted.
  - Max bundle manifest size: 64 KB.
  - Max catalog file size: 512 KB.
  - Max per-rule file size: 256 KB.
"""

from __future__ import annotations

import hashlib
import importlib.resources
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from reviewguard.policy.catalog import Catalog
from reviewguard.policy.conditions import compile_condition_regex
from reviewguard.policy.errors import (
    BundleFileTooLargeError,
    BundleManifestInvalidError,
    CatalogDigestMismatchError,
    CatalogEntryNotFoundError,
    CatalogNotFoundError,
    CatalogReferenceError,
    RuleSchemaInvalidError,
)
from reviewguard.policy.rule import (
    AnyOfCondition,
    CatalogReference,
    Condition,
    PolicyBundle,
    PolicyReference,
    Remediation,
    Rule,
)

# ── Size limits ────────────────────────────────────────────────────────────────

_MAX_BUNDLE_MANIFEST_BYTES: int = 64 * 1024         # 64 KB
_MAX_CATALOG_FILE_BYTES:    int = 512 * 1024        # 512 KB
_MAX_RULE_FILE_BYTES:       int = 256 * 1024        # 256 KB


# ── Resource directory resolution ─────────────────────────────────────────────

def _get_policies_dir() -> Path:
    """Return the absolute path to the bundled policies resource directory.

    Resolves via importlib.resources so the path works both in development
    (editable installs) and in packaged distributions.
    """
    try:
        # Python ≥ 3.9
        ref = importlib.resources.files("reviewguard") / "resources" / "policies"
        return Path(str(ref))
    except AttributeError:
        # Fallback for older runtimes (shouldn't happen with >=3.11)
        import pkg_resources
        return Path(pkg_resources.resource_filename("reviewguard", "resources/policies"))


# ── Digest computation ────────────────────────────────────────────────────────

def _compute_digest(file_paths: list[Path]) -> str:
    """Compute deterministic SHA-256 digest over a sequence of files."""
    h = hashlib.sha256()
    for path in sorted(file_paths, key=lambda p: p.as_posix()):
        h.update(path.read_bytes())
    return f"sha256:{h.hexdigest()}"


# ── YAML safe loading ─────────────────────────────────────────────────────────

def _safe_read(path: Path, max_bytes: int, label: str) -> dict[str, Any]:
    """Read and safe_load a YAML file, enforcing a size limit.

    Raises:
        BundleFileTooLargeError: if the file exceeds max_bytes.
        BundleManifestInvalidError / RuleSchemaInvalidError: on parse errors.
    """
    if not path.exists():
        raise BundleManifestInvalidError(detail=f"{label} not found: {path}")

    size = path.stat().st_size
    if size > max_bytes:
        raise BundleFileTooLargeError(
            detail=f"{label} is {size} bytes; limit is {max_bytes} bytes: {path}"
        )

    raw = path.read_text(encoding="utf-8")
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise BundleManifestInvalidError(
            detail=f"YAML parse error in {label}: {exc}"
        ) from exc

    if not isinstance(data, dict):
        raise BundleManifestInvalidError(
            detail=f"{label} must be a YAML mapping, got {type(data).__name__!r}: {path}"
        )

    return data


# ── Catalog parsing ───────────────────────────────────────────────────────────

def _parse_catalog(raw: dict[str, Any], source_path: Path) -> Catalog:
    """Parse and validate a raw YAML dict as a Catalog Pydantic model."""
    catalog_id = raw.get("catalog_id", "<unknown>")
    try:
        return Catalog(**raw)
    except ValidationError as exc:
        raise RuleSchemaInvalidError(
            detail=f"Catalog schema validation failed in {source_path}: {exc}",
            rule_id=catalog_id,
        ) from exc


def _resolve_catalog_source(
    catalog_source: dict[str, Any],
    catalog_map: dict[str, Catalog],
    rule_id: str,
) -> Any:
    """Resolve a catalog_source reference into concrete values."""
    if not isinstance(catalog_source, dict):
        raise CatalogReferenceError(
            detail=f"catalog_source must be a mapping, got {type(catalog_source).__name__!r}.",
            rule_id=rule_id,
        )

    catalog_id = catalog_source.get("catalog")
    entry_id = catalog_source.get("entry")
    field = catalog_source.get("field")

    if not catalog_id or not entry_id or not field:
        raise CatalogReferenceError(
            detail=f"catalog_source must specify 'catalog', 'entry', and 'field'. Got: {catalog_source}",
            rule_id=rule_id,
        )

    catalog = catalog_map.get(catalog_id)
    if catalog is None:
        raise CatalogNotFoundError(catalog_id=catalog_id, rule_id=rule_id)

    entry = catalog.get_entry(entry_id)
    if entry is None:
        raise CatalogEntryNotFoundError(catalog_id=catalog_id, entry_id=entry_id, rule_id=rule_id)

    parts = field.split(".")
    curr: Any = entry
    for part in parts:
        if isinstance(curr, (list, tuple)):
            curr = [getattr(item, part) if hasattr(item, part) else item.get(part) for item in curr]
        elif hasattr(curr, part):
            curr = getattr(curr, part)
        elif isinstance(curr, dict) and part in curr:
            curr = curr[part]
        else:
            raise CatalogReferenceError(
                detail=f"Field '{field}' could not be resolved on entry '{entry_id}' in catalog '{catalog_id}'.",
                rule_id=rule_id,
            )

    if isinstance(curr, tuple):
        curr = list(curr)

    return curr


# ── Condition parsing ─────────────────────────────────────────────────────────

def _parse_condition(
    raw: dict[str, Any],
    rule_id: str,
    catalog_map: dict[str, Catalog],
) -> Condition | AnyOfCondition:
    """Parse a raw condition dict, expanding catalog_source lookups."""
    if "any_of" in raw:
        sub_raw = raw["any_of"]
        if not isinstance(sub_raw, list):
            raise RuleSchemaInvalidError(
                detail="'any_of' must be a list of condition mappings.",
                rule_id=rule_id,
            )
        sub_conditions = tuple(
            _parse_condition(c, rule_id, catalog_map) for c in sub_raw
            if not isinstance(c, AnyOfCondition)  # nested any_of not supported
        )
        try:
            return AnyOfCondition(any_of=sub_conditions)
        except ValidationError as exc:
            raise RuleSchemaInvalidError(
                detail=f"AnyOfCondition validation failed: {exc}",
                rule_id=rule_id,
            ) from exc

    cond_data = dict(raw)
    if "catalog_source" in cond_data:
        resolved_value = _resolve_catalog_source(cond_data.pop("catalog_source"), catalog_map, rule_id)
        cond_data["value"] = resolved_value

    try:
        return Condition(**cond_data)
    except (ValidationError, TypeError) as exc:
        raise RuleSchemaInvalidError(
            detail=f"Condition validation failed: {exc}",
            rule_id=rule_id,
        ) from exc


# ── Rule parsing ──────────────────────────────────────────────────────────────

def _parse_rule(
    raw: dict[str, Any],
    source_path: Path,
    catalog_map: dict[str, Catalog],
) -> Rule:
    """Parse, resolve catalog references, and validate a raw YAML dict as a Rule model."""
    rule_id = raw.get("rule_id", "<unknown>")

    try:
        data = dict(raw)

        # 1. Resolve catalog_ref if present
        if "catalog_ref" in data and data["catalog_ref"] is not None:
            cat_ref_raw = data["catalog_ref"]
            if not isinstance(cat_ref_raw, dict):
                raise CatalogReferenceError(
                    detail="'catalog_ref' must be a mapping of catalog and entry.",
                    rule_id=rule_id,
                )
            catalog_id = cat_ref_raw.get("catalog")
            entry_id = cat_ref_raw.get("entry")
            if not catalog_id or not entry_id:
                raise CatalogReferenceError(
                    detail="'catalog_ref' must contain 'catalog' and 'entry'.",
                    rule_id=rule_id,
                )

            catalog = catalog_map.get(catalog_id)
            if catalog is None:
                raise CatalogNotFoundError(catalog_id=catalog_id, rule_id=rule_id)

            entry = catalog.get_entry(entry_id)
            if entry is None:
                raise CatalogEntryNotFoundError(catalog_id=catalog_id, entry_id=entry_id, rule_id=rule_id)

            data["catalog_ref"] = CatalogReference(catalog=catalog_id, entry=entry_id)

            # Auto-populate policy_reference from catalog entry if not explicitly set
            if "policy_reference" not in data or data["policy_reference"] is None:
                data["policy_reference"] = PolicyReference(
                    authority=entry.authority,
                    document=entry.document,
                    section=entry.section,
                    url=entry.url,
                )

        if "policy_reference" in data and isinstance(data["policy_reference"], dict):
            data["policy_reference"] = PolicyReference(**data["policy_reference"])

        if "remediation" in data and isinstance(data["remediation"], dict):
            data["remediation"] = Remediation(**data["remediation"])

        raw_conditions = data.get("conditions", [])
        if not isinstance(raw_conditions, list):
            raise RuleSchemaInvalidError(
                detail="'conditions' must be a list.",
                rule_id=rule_id,
            )
        data["conditions"] = tuple(
            _parse_condition(c, rule_id, catalog_map) for c in raw_conditions
        )

        if "platforms" in data and isinstance(data["platforms"], list):
            data["platforms"] = tuple(data["platforms"])

        rule = Rule(**data)
    except (KeyError, TypeError) as exc:
        raise RuleSchemaInvalidError(
            detail=f"Missing or malformed field in rule file {source_path}: {exc}",
            rule_id=rule_id,
        ) from exc
    except ValidationError as exc:
        raise RuleSchemaInvalidError(
            detail=f"Rule schema validation failed in {source_path}: {exc}",
            rule_id=rule_id,
        ) from exc

    return rule


# ── Regex pre-compilation pass ────────────────────────────────────────────────

def _precompile_regexes(rules: list[Rule]) -> None:
    """Pre-compile all regex_match patterns in all rules at load time."""
    for rule in rules:
        for cond in rule.conditions:
            if isinstance(cond, AnyOfCondition):
                _precompile_from_conditions(cond.any_of, rule.rule_id)
            else:
                _precompile_single(cond, rule.rule_id)


def _precompile_from_conditions(
    conditions: tuple[Condition, ...], rule_id: str
) -> None:
    for cond in conditions:
        _precompile_single(cond, rule_id)


def _precompile_single(cond: Condition, rule_id: str) -> None:
    if cond.operator == "regex_match" and isinstance(cond.value, str):
        compile_condition_regex(cond.value, rule_id=rule_id)


# ── Public API ─────────────────────────────────────────────────────────────────

def load_bundle(policies_dir: Path | None = None) -> PolicyBundle:
    """Load, validate, and resolve the policy bundle and its authoritative catalogs.

    Args:
        policies_dir: Override the default resource directory. Used in tests.

    Returns:
        A validated, immutable PolicyBundle with catalogs and resolved rules.

    Raises:
        BundleManifestInvalidError: If bundle.yaml is missing, malformed, or oversized.
        RuleSchemaInvalidError: If any rule or catalog fails schema validation.
        CatalogError: If catalog references cannot be resolved or digests mismatch.
        BundleFileTooLargeError: If any file exceeds size limits.
    """
    base_dir = policies_dir or _get_policies_dir()
    manifest_path = base_dir / "bundle.yaml"

    # 1. Load and validate the bundle manifest
    manifest_raw = _safe_read(manifest_path, _MAX_BUNDLE_MANIFEST_BYTES, "bundle.yaml")

    required_manifest_keys = {"bundle_id", "bundle_version", "created_at", "rules"}
    missing = required_manifest_keys - manifest_raw.keys()
    if missing:
        raise BundleManifestInvalidError(
            detail=f"bundle.yaml is missing required keys: {sorted(missing)}"
        )

    # 2. Load and validate catalogs
    catalog_paths_raw = manifest_raw.get("catalogs", [])
    if not isinstance(catalog_paths_raw, list):
        raise BundleManifestInvalidError(
            detail="bundle.yaml 'catalogs' must be a list of relative file paths."
        )

    catalogs: list[Catalog] = []
    catalog_map: dict[str, Catalog] = {}
    catalog_file_paths: list[Path] = []

    for rel_path_str in catalog_paths_raw:
        cat_path = base_dir / rel_path_str
        catalog_file_paths.append(cat_path)
        cat_raw = _safe_read(cat_path, _MAX_CATALOG_FILE_BYTES, rel_path_str)
        catalog = _parse_catalog(cat_raw, cat_path)
        if catalog.catalog_id in catalog_map:
            raise BundleManifestInvalidError(
                detail=f"Duplicate catalog_id '{catalog.catalog_id}' in bundle."
            )
        catalog_map[catalog.catalog_id] = catalog
        catalogs.append(catalog)

    # Verify catalogs_digest if specified
    expected_catalogs_digest = manifest_raw.get("catalogs_digest")
    if expected_catalogs_digest:
        actual_catalogs_digest = _compute_digest(catalog_file_paths)
        if actual_catalogs_digest != expected_catalogs_digest:
            raise CatalogDigestMismatchError(
                expected=expected_catalogs_digest,
                actual=actual_catalogs_digest,
            )

    # 3. Load and validate rules with catalog resolution
    rule_paths: list[str] = manifest_raw.get("rules", [])
    if not isinstance(rule_paths, list):
        raise BundleManifestInvalidError(
            detail="bundle.yaml 'rules' must be a list of relative file paths."
        )

    rules: list[Rule] = []
    rule_file_paths: list[Path] = []

    for rel_path_str in rule_paths:
        rule_path = base_dir / rel_path_str
        rule_file_paths.append(rule_path)
        rule_raw = _safe_read(rule_path, _MAX_RULE_FILE_BYTES, rel_path_str)
        rule = _parse_rule(rule_raw, rule_path, catalog_map)
        rules.append(rule)

    # Verify rules_digest if specified
    expected_rules_digest = manifest_raw.get("rules_digest")
    if expected_rules_digest:
        actual_rules_digest = _compute_digest(rule_file_paths)
        if actual_rules_digest != expected_rules_digest:
            raise BundleManifestInvalidError(
                detail=f"Rules SHA-256 mismatch. Expected {expected_rules_digest}, got {actual_rules_digest}."
            )

    # 4. Pre-compile regex patterns (safety check at load time)
    _precompile_regexes(rules)

    # 5. Assemble the immutable PolicyBundle
    try:
        bundle = PolicyBundle(
            bundle_id=manifest_raw["bundle_id"],
            bundle_version=manifest_raw["bundle_version"],
            created_at=str(manifest_raw["created_at"]),
            catalogs_digest=expected_catalogs_digest,
            rules_digest=expected_rules_digest,
            catalogs=tuple(catalogs),
            rules=tuple(rules),
        )
    except (ValidationError, KeyError, TypeError) as exc:
        raise BundleManifestInvalidError(
            detail=f"PolicyBundle assembly failed: {exc}"
        ) from exc

    return bundle
