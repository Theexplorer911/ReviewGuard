"""Unit tests for policy/loader.py — safe YAML loading."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest
import yaml

from reviewguard.policy.errors import BundleFileTooLargeError, BundleManifestInvalidError, RuleSchemaInvalidError
from reviewguard.policy.loader import load_bundle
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
