"""Shared fixtures and helpers for policy unit tests."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest
import yaml

from reviewguard.domain.models import CoverageGap, Observation, ScanResult


# ── Observation factory ────────────────────────────────────────────────────────

def make_observation(
    kind: str,
    value: str | int | bool | None,
    obs_id: str | None = None,
    locator: str = "test.locator",
    source_path: str = "Payload/App.app/Info.plist",
) -> Observation:
    """Construct a minimal valid Observation for testing."""
    return Observation(
        id=obs_id or f"sha256-{kind}-{str(value)[:16]}",
        kind=kind,
        locator=locator,
        value=value,
        source_path=source_path,
        extractor="test_extractor",
        extractor_version="0.0.1",
    )


def make_gap(locator: str = "privacy_manifest.file", reason: str = "parse_error") -> CoverageGap:
    return CoverageGap(locator=locator, reason=reason)


def make_scan_result(
    observations: list[Observation] | None = None,
    gaps: list[CoverageGap] | None = None,
    platform: str = "ipa",
) -> ScanResult:
    """Construct a minimal ScanResult for testing."""
    return ScanResult(
        artifact_sha256="a" * 64,
        artifact_kind=platform,  # type: ignore[arg-type]
        scanner_version="0.1.0",
        observations=tuple(observations or []),
        coverage_gaps=tuple(gaps or []),
        diagnostics=(),
    )


# ── Temporary rule YAML directory ─────────────────────────────────────────────

def write_bundle(tmp_path: Path, rule_yaml: str, rule_rel: str = "ios/TEST-001.yaml") -> Path:
    """Write a minimal bundle.yaml + one rule file to tmp_path. Returns policies_dir."""
    rule_path = tmp_path / rule_rel
    rule_path.parent.mkdir(parents=True, exist_ok=True)
    rule_path.write_text(textwrap.dedent(rule_yaml), encoding="utf-8")

    manifest = {
        "bundle_id": "test-bundle",
        "bundle_version": "0.0.1",
        "created_at": "2026-10-18",
        "rules": [rule_rel],
    }
    (tmp_path / "bundle.yaml").write_text(
        yaml.dump(manifest, default_flow_style=False), encoding="utf-8"
    )
    return tmp_path


MINIMAL_RULE_YAML = """\
rule_id:       "TEST-001"
rule_version:  "1.0.0"
title:         "Test Rule"
platforms:     ["ios"]
min_platform_version: null
category:      "test"
severity:      "HIGH"
confidence:    "DEFINITIVE"
policy_reference:
  authority: "Test"
  document: "Test Doc"
  section: "1.1"
  url: "https://example.com"
evidence_requirement: "REQUIRED"
conditions:
  - observation_kind: "privacy_manifest_present"
    operator: "equals"
    value: false
remediation:
  summary: "Fix it."
  steps:
    - "Step one."
  documentation_url: "https://example.com"
"""
