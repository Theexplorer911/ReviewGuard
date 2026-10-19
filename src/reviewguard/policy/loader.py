"""Safe YAML bundle loader.

Responsibilities:
  - Read bundle.yaml manifest (size-limited).
  - Resolve and read individual rule YAML files (size-limited).
  - Validate all raw dicts against Pydantic models (extra="forbid").
  - Pre-compile regex_match patterns for all loaded rules.
  - Return an immutable PolicyBundle.

Security rules:
  - yaml.safe_load() only — never yaml.load().
  - File paths are resolved relative to the canonical policy resources directory.
  - User-supplied paths are NOT accepted.
  - Max bundle manifest size: 64 KB.
  - Max per-rule file size: 256 KB.
"""

from __future__ import annotations

import importlib.resources
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from reviewguard.policy.conditions import compile_condition_regex
from reviewguard.policy.errors import (
    BundleManifestInvalidError,
    BundleFileTooLargeError,
    RuleSchemaInvalidError,
)
from reviewguard.policy.rule import (
    AnyOfCondition,
    Condition,
    PolicyBundle,
    PolicyReference,
    Remediation,
    Rule,
)

# ── Size limits ────────────────────────────────────────────────────────────────

_MAX_BUNDLE_MANIFEST_BYTES: int = 64 * 1024         # 64 KB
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


# ── Condition parsing ─────────────────────────────────────────────────────────

def _parse_condition(raw: dict[str, Any], rule_id: str) -> Condition | AnyOfCondition:
    """Parse a raw condition dict into a Condition or AnyOfCondition."""
    if "any_of" in raw:
        sub_raw = raw["any_of"]
        if not isinstance(sub_raw, list):
            raise RuleSchemaInvalidError(
                detail="'any_of' must be a list of condition mappings.",
                rule_id=rule_id,
            )
        sub_conditions = tuple(
            _parse_condition(c, rule_id) for c in sub_raw
            if not isinstance(c, AnyOfCondition)  # nested any_of not supported
        )
        try:
            return AnyOfCondition(any_of=sub_conditions)
        except ValidationError as exc:
            raise RuleSchemaInvalidError(
                detail=f"AnyOfCondition validation failed: {exc}",
                rule_id=rule_id,
            ) from exc
    else:
        try:
            return Condition(**raw)
        except (ValidationError, TypeError) as exc:
            raise RuleSchemaInvalidError(
                detail=f"Condition validation failed: {exc}",
                rule_id=rule_id,
            ) from exc


# ── Rule parsing ──────────────────────────────────────────────────────────────

def _parse_rule(raw: dict[str, Any], source_path: Path) -> Rule:
    """Parse and validate a raw YAML dict as a Rule Pydantic model."""
    rule_id = raw.get("rule_id", "<unknown>")

    try:
        data = dict(raw)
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
        data["conditions"] = tuple(_parse_condition(c, rule_id) for c in raw_conditions)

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
    """Load and validate the policy bundle from the resources directory.

    Args:
        policies_dir: Override the default resource directory. Used in tests.

    Returns:
        A validated, immutable PolicyBundle.

    Raises:
        BundleManifestInvalidError: If bundle.yaml is missing, malformed, or oversized.
        RuleSchemaInvalidError: If any rule YAML file fails schema validation.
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

    rule_paths: list[str] = manifest_raw.get("rules", [])
    if not isinstance(rule_paths, list):
        raise BundleManifestInvalidError(
            detail="bundle.yaml 'rules' must be a list of relative file paths."
        )

    # 2. Load and validate each rule file
    rules: list[Rule] = []
    for rel_path_str in rule_paths:
        rule_path = base_dir / rel_path_str
        rule_raw = _safe_read(rule_path, _MAX_RULE_FILE_BYTES, rel_path_str)
        rule = _parse_rule(rule_raw, rule_path)
        rules.append(rule)

    # 3. Pre-compile regex patterns (safety check at load time)
    _precompile_regexes(rules)

    # 4. Assemble the immutable PolicyBundle
    try:
        bundle = PolicyBundle(
            bundle_id=manifest_raw["bundle_id"],
            bundle_version=manifest_raw["bundle_version"],
            created_at=str(manifest_raw["created_at"]),
            rules=tuple(rules),
        )
    except (ValidationError, KeyError, TypeError) as exc:
        raise BundleManifestInvalidError(
            detail=f"PolicyBundle assembly failed: {exc}"
        ) from exc

    return bundle
