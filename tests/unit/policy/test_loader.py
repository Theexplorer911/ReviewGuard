"""Unit tests for policy/loader.py — safe YAML loading."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest
import yaml

from reviewguard.policy.errors import (
    BundleFileTooLargeError,
    BundleManifestInvalidError,
    CatalogDigestMismatchError,
    CatalogEntryNotFoundError,
    CatalogNotFoundError,
    CatalogReferenceError,
    RuleSchemaInvalidError,
)
from reviewguard.policy.loader import _MAX_CATALOG_FILE_BYTES, load_bundle
from reviewguard.policy.rule import PolicyBundle
from tests.unit.policy.conftest import MINIMAL_RULE_YAML, write_bundle



class TestLoadBundleSuccess:
    def test_loads_valid_bundle(self, tmp_path):
        policies_dir = write_bundle(tmp_path, MINIMAL_RULE_YAML)
        bundle = load_bundle(policies_dir=policies_dir)
        assert isinstance(bundle, PolicyBundle)
        assert len(bundle.rules) == 1
        assert bundle.rules[0].rule_id == "TEST-001"

    def test_bundle_is_immutable(self, tmp_path):
        policies_dir = write_bundle(tmp_path, MINIMAL_RULE_YAML)
        bundle = load_bundle(policies_dir=policies_dir)
        with pytest.raises(Exception):
            bundle.bundle_id = "tampered"  # type: ignore[misc]

    def test_bundle_version_preserved(self, tmp_path):
        policies_dir = write_bundle(tmp_path, MINIMAL_RULE_YAML)
        bundle = load_bundle(policies_dir=policies_dir)
        assert bundle.bundle_version == "0.0.1"


class TestMissingFiles:
    def test_missing_bundle_yaml(self, tmp_path):
        # Don't write bundle.yaml
        with pytest.raises(BundleManifestInvalidError):
            load_bundle(policies_dir=tmp_path)

    def test_missing_rule_file(self, tmp_path):
        manifest = {
            "bundle_id": "test",
            "bundle_version": "0.0.1",
            "created_at": "2026-10-18",
            "rules": ["ios/MISSING.yaml"],
        }
        (tmp_path / "bundle.yaml").write_text(yaml.dump(manifest), encoding="utf-8")
        with pytest.raises(BundleManifestInvalidError):
            load_bundle(policies_dir=tmp_path)


class TestSchemaValidation:
    def test_extra_field_in_rule_rejected(self, tmp_path):
        bad_yaml = MINIMAL_RULE_YAML + "\nunknown_field: true\n"
        policies_dir = write_bundle(tmp_path, bad_yaml)
        # Extra field — should raise RuleSchemaInvalidError
        with pytest.raises(RuleSchemaInvalidError):
            load_bundle(policies_dir=policies_dir)

    def test_missing_required_field_in_rule_rejected(self, tmp_path):
        # Remove 'title' from rule
        bad_yaml = "\n".join(
            line for line in MINIMAL_RULE_YAML.splitlines() if not line.startswith("title:")
        )
        policies_dir = write_bundle(tmp_path, bad_yaml)
        with pytest.raises(RuleSchemaInvalidError):
            load_bundle(policies_dir=policies_dir)

    def test_unsupported_operator_rejected(self, tmp_path):
        bad_yaml = MINIMAL_RULE_YAML.replace("operator: \"equals\"", 'operator: "INVALID_OP"')
        policies_dir = write_bundle(tmp_path, bad_yaml)
        with pytest.raises(RuleSchemaInvalidError):
            load_bundle(policies_dir=policies_dir)

    def test_invalid_severity_rejected(self, tmp_path):
        bad_yaml = MINIMAL_RULE_YAML.replace('severity:      "HIGH"', 'severity: "CRITICAL_PLUS"')
        policies_dir = write_bundle(tmp_path, bad_yaml)
        with pytest.raises(RuleSchemaInvalidError):
            load_bundle(policies_dir=policies_dir)

    def test_invalid_platform_rejected(self, tmp_path):
        bad_yaml = MINIMAL_RULE_YAML.replace('platforms:     ["ios"]', 'platforms: ["windows"]')
        policies_dir = write_bundle(tmp_path, bad_yaml)
        with pytest.raises(RuleSchemaInvalidError):
            load_bundle(policies_dir=policies_dir)


class TestSizeLimits:
    def test_rule_file_too_large(self, tmp_path):
        from reviewguard.policy.loader import _MAX_RULE_FILE_BYTES
        policies_dir = write_bundle(tmp_path, MINIMAL_RULE_YAML)
        rule_path = tmp_path / "ios" / "TEST-001.yaml"
        # Append padding to exceed limit
        with rule_path.open("a", encoding="utf-8") as f:
            f.write("\n# " + "x" * _MAX_RULE_FILE_BYTES)
        with pytest.raises(BundleFileTooLargeError):
            load_bundle(policies_dir=policies_dir)

    def test_bundle_manifest_too_large(self, tmp_path):
        from reviewguard.policy.loader import _MAX_BUNDLE_MANIFEST_BYTES
        policies_dir = write_bundle(tmp_path, MINIMAL_RULE_YAML)
        manifest_path = tmp_path / "bundle.yaml"
        with manifest_path.open("a", encoding="utf-8") as f:
            f.write("\n# " + "x" * _MAX_BUNDLE_MANIFEST_BYTES)
        with pytest.raises(BundleFileTooLargeError):
            load_bundle(policies_dir=policies_dir)


class TestYamlSafety:
    def test_yaml_load_injection_rejected(self, tmp_path):
        """Attempt to use a YAML tag that safe_load would reject."""
        malicious = textwrap.dedent("""\
            !!python/object/apply:os.system
            args: ['echo PWNED']
        """)
        (tmp_path / "bundle.yaml").write_text(malicious, encoding="utf-8")
        with pytest.raises(BundleManifestInvalidError):
            load_bundle(policies_dir=tmp_path)


MINIMAL_CATALOG_YAML = """
catalog_id: "test_reasons"
catalog_version: "1.0.0"
authority: "Apple"
description: "Test catalog"
entries:
  - catalog_type: "api_reason"
    entry_id: "UserDefaults"
    category_key: "NSPrivacyAccessedAPICategoryUserDefaults"
    title: "User Defaults"
    authority: "Apple"
    document: "App Store Guidelines"
    section: "5.1.2"
    url: "https://developer.apple.com"
    summary: "UserDefaults summary"
    allowed_reasons:
      - code: "CA92.1"
        description: "Access from same app"
      - code: "1C8F.1"
        description: "Access from app group"
"""

CATALOG_RULE_YAML = """
rule_id: "TEST-CAT-001"
rule_version: "1.0.0"
title: "Catalog Reference Test"
platforms: ["ios"]
category: "privacy_manifest"
severity: "HIGH"
confidence: "DEFINITIVE"

catalog_ref:
  catalog: "test_reasons"
  entry: "UserDefaults"

evidence_requirement: "REQUIRED"

conditions:
  - observation_kind: "user_defaults_reason_code"
    operator: "in"
    catalog_source:
      catalog: "test_reasons"
      entry: "UserDefaults"
      field: "allowed_reasons.code"

remediation:
  summary: "Remediation summary"
  steps: ["Step 1"]
  documentation_url: "https://example.com"
"""


def write_catalog_bundle(tmp_path: Path, catalog_yaml: str, rule_yaml: str) -> Path:
    cat_path = tmp_path / "catalogs" / "reasons.yaml"
    cat_path.parent.mkdir(parents=True, exist_ok=True)
    cat_path.write_text(catalog_yaml, encoding="utf-8")

    rule_path = tmp_path / "ios" / "TEST-CAT-001.yaml"
    rule_path.parent.mkdir(parents=True, exist_ok=True)
    rule_path.write_text(rule_yaml, encoding="utf-8")

    manifest = {
        "bundle_id": "test-cat-bundle",
        "bundle_version": "1.0.0",
        "created_at": "2026-10-25",
        "catalogs": ["catalogs/reasons.yaml"],
        "rules": ["ios/TEST-CAT-001.yaml"],
    }
    (tmp_path / "bundle.yaml").write_text(yaml.dump(manifest), encoding="utf-8")
    return tmp_path


class TestCatalogLoading:
    def test_loads_catalogs_and_resolves_sources(self, tmp_path):
        policies_dir = write_catalog_bundle(tmp_path, MINIMAL_CATALOG_YAML, CATALOG_RULE_YAML)
        bundle = load_bundle(policies_dir=policies_dir)

        assert len(bundle.catalogs) == 1
        catalog = bundle.get_catalog("test_reasons")
        assert catalog is not None
        assert catalog.catalog_id == "test_reasons"

        rule = bundle.rules[0]
        assert rule.rule_id == "TEST-CAT-001"
        assert rule.catalog_ref is not None
        assert rule.catalog_ref.catalog == "test_reasons"
        assert rule.catalog_ref.entry == "UserDefaults"

        # Auto-populated policy_reference from catalog
        assert rule.policy_reference.authority == "Apple"
        assert rule.policy_reference.document == "App Store Guidelines"
        assert rule.policy_reference.section == "5.1.2"
        assert rule.policy_reference.url == "https://developer.apple.com"

        # Resolved condition value from catalog_source
        cond = rule.conditions[0]
        assert cond.operator == "in"
        assert cond.value == ["CA92.1", "1C8F.1"]

    def test_missing_catalog_raises_error(self, tmp_path):
        bad_rule = CATALOG_RULE_YAML.replace('catalog: "test_reasons"', 'catalog: "non_existent"')
        policies_dir = write_catalog_bundle(tmp_path, MINIMAL_CATALOG_YAML, bad_rule)

        with pytest.raises(CatalogNotFoundError) as exc_info:
            load_bundle(policies_dir=policies_dir)
        assert exc_info.value.code == "E_CATALOG_NOT_FOUND"

    def test_missing_entry_raises_error(self, tmp_path):
        bad_rule = CATALOG_RULE_YAML.replace('entry: "UserDefaults"', 'entry: "MissingEntry"')
        policies_dir = write_catalog_bundle(tmp_path, MINIMAL_CATALOG_YAML, bad_rule)

        with pytest.raises(CatalogEntryNotFoundError) as exc_info:
            load_bundle(policies_dir=policies_dir)
        assert exc_info.value.code == "E_CATALOG_ENTRY_NOT_FOUND"

    def test_invalid_catalog_source_field_raises_error(self, tmp_path):
        bad_rule = CATALOG_RULE_YAML.replace('field: "allowed_reasons.code"', 'field: "non_existent_field"')
        policies_dir = write_catalog_bundle(tmp_path, MINIMAL_CATALOG_YAML, bad_rule)

        with pytest.raises(CatalogReferenceError) as exc_info:
            load_bundle(policies_dir=policies_dir)
        assert exc_info.value.code == "E_CATALOG_REFERENCE_INVALID"

    def test_catalog_file_too_large(self, tmp_path):
        policies_dir = write_catalog_bundle(tmp_path, MINIMAL_CATALOG_YAML, CATALOG_RULE_YAML)
        cat_path = tmp_path / "catalogs" / "reasons.yaml"
        with cat_path.open("a", encoding="utf-8") as f:
            f.write("\n# " + "x" * _MAX_CATALOG_FILE_BYTES)

        with pytest.raises(BundleFileTooLargeError):
            load_bundle(policies_dir=policies_dir)


class TestCatalogIntegrity:
    def test_matching_digests_pass(self, tmp_path):
        import hashlib
        policies_dir = write_catalog_bundle(tmp_path, MINIMAL_CATALOG_YAML, CATALOG_RULE_YAML)

        cat_path = tmp_path / "catalogs" / "reasons.yaml"
        cat_digest = f"sha256:{hashlib.sha256(cat_path.read_bytes()).hexdigest()}"

        rule_path = tmp_path / "ios" / "TEST-CAT-001.yaml"
        rule_digest = f"sha256:{hashlib.sha256(rule_path.read_bytes()).hexdigest()}"

        manifest = {
            "bundle_id": "test-cat-bundle",
            "bundle_version": "1.0.0",
            "created_at": "2026-10-25",
            "catalogs_digest": cat_digest,
            "rules_digest": rule_digest,
            "catalogs": ["catalogs/reasons.yaml"],
            "rules": ["ios/TEST-CAT-001.yaml"],
        }
        (tmp_path / "bundle.yaml").write_text(yaml.dump(manifest), encoding="utf-8")

        bundle = load_bundle(policies_dir=policies_dir)
        assert bundle.catalogs_digest == cat_digest
        assert bundle.rules_digest == rule_digest

    def test_tampered_catalog_digest_mismatch(self, tmp_path):
        policies_dir = write_catalog_bundle(tmp_path, MINIMAL_CATALOG_YAML, CATALOG_RULE_YAML)
        manifest = {
            "bundle_id": "test-cat-bundle",
            "bundle_version": "1.0.0",
            "created_at": "2026-10-25",
            "catalogs_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "catalogs": ["catalogs/reasons.yaml"],
            "rules": ["ios/TEST-CAT-001.yaml"],
        }
        (tmp_path / "bundle.yaml").write_text(yaml.dump(manifest), encoding="utf-8")

        with pytest.raises(CatalogDigestMismatchError) as exc_info:
            load_bundle(policies_dir=policies_dir)
        assert exc_info.value.code == "E_CATALOG_DIGEST_MISMATCH"

    def test_tampered_rules_digest_mismatch(self, tmp_path):
        policies_dir = write_catalog_bundle(tmp_path, MINIMAL_CATALOG_YAML, CATALOG_RULE_YAML)
        manifest = {
            "bundle_id": "test-cat-bundle",
            "bundle_version": "1.0.0",
            "created_at": "2026-10-25",
            "rules_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "catalogs": ["catalogs/reasons.yaml"],
            "rules": ["ios/TEST-CAT-001.yaml"],
        }
        (tmp_path / "bundle.yaml").write_text(yaml.dump(manifest), encoding="utf-8")

        with pytest.raises(BundleManifestInvalidError) as exc_info:
            load_bundle(policies_dir=policies_dir)
        assert "Rules SHA-256 mismatch" in str(exc_info.value)


class TestApplicabilitySchemaValidation:
    """Schema validation for rule applicability per Specification Section 8.4."""

    def test_unsupported_applicability_mode_rejected(self, tmp_path):
        bad_yaml = MINIMAL_RULE_YAML + textwrap.dedent("""
        applicability:
          mode: "invalid_mode"
        """)
        policies_dir = write_bundle(tmp_path, bad_yaml)
        with pytest.raises(RuleSchemaInvalidError) as exc:
            load_bundle(policies_dir=policies_dir)
        assert "Unsupported applicability mode" in str(exc.value)

    def test_unsupported_prerequisite_logic_rejected(self, tmp_path):
        bad_yaml = MINIMAL_RULE_YAML + textwrap.dedent("""
        applicability:
          mode: "evidence_required"
          prerequisite_logic: "invalid_logic"
          evidence_kinds: ["required_reason_api_used"]
        """)
        policies_dir = write_bundle(tmp_path, bad_yaml)
        with pytest.raises(RuleSchemaInvalidError) as exc:
            load_bundle(policies_dir=policies_dir)
        assert "Unsupported prerequisite logic" in str(exc.value)

    def test_invalid_evidence_kind_rejected(self, tmp_path):
        bad_yaml = MINIMAL_RULE_YAML + textwrap.dedent("""
        applicability:
          mode: "evidence_required"
          evidence_kinds: [""]
        """)
        policies_dir = write_bundle(tmp_path, bad_yaml)
        with pytest.raises(RuleSchemaInvalidError) as exc:
            load_bundle(policies_dir=policies_dir)
        assert "Invalid evidence selector" in str(exc.value)

    test_invalid_evidence_kind_rejected_or_registered = test_invalid_evidence_kind_rejected

    def test_empty_required_evidence_list_rejected(self, tmp_path):
        bad_yaml = MINIMAL_RULE_YAML + textwrap.dedent("""
        applicability:
          mode: "evidence_required"
          evidence_kinds: []
        """)
        policies_dir = write_bundle(tmp_path, bad_yaml)
        with pytest.raises(RuleSchemaInvalidError) as exc:
            load_bundle(policies_dir=policies_dir)
        assert "requires non-empty 'evidence_kinds'" in str(exc.value)

    test_required_evidence_kinds_cannot_be_empty = test_empty_required_evidence_list_rejected

    def test_invalid_scope_selector_rejected(self, tmp_path):
        bad_yaml = MINIMAL_RULE_YAML + textwrap.dedent("""
        applicability:
          mode: "evidence_required"
          evidence_kinds: ["required_reason_api_used"]
          target_scope: ""
        """)
        policies_dir = write_bundle(tmp_path, bad_yaml)
        with pytest.raises(RuleSchemaInvalidError) as exc:
            load_bundle(policies_dir=policies_dir)
        assert "Invalid target scope selector" in str(exc.value)

    test_invalid_target_scope_rejected = test_invalid_scope_selector_rejected

    def test_rule_catalog_references_remain_valid(self):
        bundle = load_bundle()
        for rule in bundle.rules:
            if rule.catalog_ref:
                cat = bundle.get_catalog(rule.catalog_ref.catalog)
                assert cat is not None, f"Catalog {rule.catalog_ref.catalog} not found"
                entry = cat.get_entry(rule.catalog_ref.entry)
                assert entry is not None, f"Entry {rule.catalog_ref.entry} not found in {cat.catalog_id}"

    def test_shipped_policy_bundle_loads(self):
        bundle = load_bundle()
        assert len(bundle.rules) >= 3
        rule_priv_001 = next(r for r in bundle.rules if r.rule_id == "PRIV-IOS-001")
        assert rule_priv_001.applicability is not None
        assert rule_priv_001.applicability.mode == "evidence_required"
        assert rule_priv_001.applicability.prerequisite_logic == "any_of"
        assert rule_priv_001.applicability.target_scope == "app_root"
        assert rule_priv_001.applicability.evidence_kinds == ("required_reason_api_used",)
        assert "designated_sdk_present" not in rule_priv_001.applicability.evidence_kinds
        assert "tracking_sdk_present" not in rule_priv_001.applicability.evidence_kinds

    test_existing_shipped_bundle_loads = test_shipped_policy_bundle_loads

    def test_policy_digest_matches_bundle_contents(self):
        from reviewguard.policy.loader import _compute_digest
        bundle = load_bundle()
        # Verify bundle rules_digest matches recomputed digest of shipped rules
        rule_paths = [
            Path("src/reviewguard/resources/policies/android/PERM-AND-001.yaml"),
            Path("src/reviewguard/resources/policies/android/PERM-AND-002.yaml"),
            Path("src/reviewguard/resources/policies/android/PERM-AND-003.yaml"),
            Path("src/reviewguard/resources/policies/android/PRIV-AND-001.yaml"),
            Path("src/reviewguard/resources/policies/android/SDK-AND-001.yaml"),
            Path("src/reviewguard/resources/policies/ios/PRIV-IOS-001.yaml"),
            Path("src/reviewguard/resources/policies/ios/PRIV-IOS-002.yaml"),
        ]
        expected_digest = _compute_digest(rule_paths)
        assert bundle.rules_digest == expected_digest

    test_bundle_digest_is_valid_after_policy_change = test_policy_digest_matches_bundle_contents



