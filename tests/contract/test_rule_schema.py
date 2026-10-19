"""Contract test — every shipped rule YAML validates against the Rule schema.

This test catches any hand-authored rule YAML that fails Pydantic validation
before it can reach production.
"""

from __future__ import annotations

import importlib.resources
from pathlib import Path

import pytest

from reviewguard.policy.loader import load_bundle, _get_policies_dir
from reviewguard.policy.rule import PolicyBundle


def test_shipped_bundle_loads_without_error():
    """The bundled policy files must load without validation errors."""
    bundle = load_bundle()
    assert isinstance(bundle, PolicyBundle)
    assert len(bundle.rules) > 0


def test_all_rules_have_unique_ids():
    bundle = load_bundle()
    ids = [r.rule_id for r in bundle.rules]
    assert len(ids) == len(set(ids)), f"Duplicate rule_ids found: {ids}"


def test_all_rules_have_valid_semver_versions():
    """Rule versions must follow semver x.y.z format."""
    bundle = load_bundle()
    import re
    semver_re = re.compile(r"^\d+\.\d+\.\d+$")
    for rule in bundle.rules:
        assert semver_re.match(rule.rule_version), (
            f"Rule {rule.rule_id!r} has non-semver version: {rule.rule_version!r}"
        )


def test_all_rules_have_non_empty_remediation_steps():
    bundle = load_bundle()
    for rule in bundle.rules:
        assert len(rule.remediation.steps) > 0, (
            f"Rule {rule.rule_id!r} has empty remediation steps."
        )


def test_all_rules_have_policy_reference_url():
    bundle = load_bundle()
    for rule in bundle.rules:
        assert rule.policy_reference.url.startswith("http"), (
            f"Rule {rule.rule_id!r} has invalid policy_reference.url: "
            f"{rule.policy_reference.url!r}"
        )


def test_bundle_version_format():
    bundle = load_bundle()
    import re
    assert re.match(r"^\d+\.\d+\.\d+$", bundle.bundle_version), (
        f"bundle_version is not semver: {bundle.bundle_version!r}"
    )
