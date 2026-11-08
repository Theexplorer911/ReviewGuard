"""Shared fixtures and helpers for findings unit tests."""

from __future__ import annotations

import pytest

from reviewguard.domain.models import CoverageGap, Observation, ScanResult
from reviewguard.policy.rule import (
    Condition,
    EvidenceStatus,
    PolicyBundle,
    PolicyReference,
    Remediation,
    Rule,
    RuleEvaluationResult,
)


def make_obs(
    kind: str = "privacy_manifest_present",
    value: str | int | bool | None = False,
    obs_id: str | None = None,
    locator: str = "Payload/App.app/Info.plist#PrivacyInfo",
    source_path: str = "Payload/App.app/Info.plist",
    extractor: str = "test_extractor",
    extractor_version: str = "1.0.0",
) -> Observation:
    """Create a minimal valid Observation for testing."""
    return Observation(
        id=obs_id or f"obs-{kind}-{str(value)}",
        kind=kind,
        locator=locator,
        value=value,
        source_path=source_path,
        extractor=extractor,
        extractor_version=extractor_version,
    )


def make_rule(
    rule_id: str = "PRIV-IOS-001",
    rule_version: str = "1.0.0",
    title: str = "Privacy Nutrition Label — Missing Data Collection",
    category: str = "privacy_manifest",
    severity: str = "HIGH",
    confidence: str = "DEFINITIVE",
    evidence_requirement: str = "REQUIRED",
    platforms: tuple[str, ...] = ("ios",),
    remediation_summary: str = "Add a PrivacyInfo.xcprivacy manifest.",
) -> Rule:
    """Create a minimal valid Rule for testing."""
    return Rule(
        rule_id=rule_id,
        rule_version=rule_version,
        title=title,
        platforms=platforms,  # type: ignore[arg-type]
        category=category,
        severity=severity,  # type: ignore[arg-type]
        confidence=confidence,  # type: ignore[arg-type]
        policy_reference=PolicyReference(
            authority="Apple",
            document="App Store Review Guidelines",
            section="5.1.2",
            url="https://developer.apple.com/app-store/review/guidelines/#5.1.2",
        ),
        evidence_requirement=evidence_requirement,  # type: ignore[arg-type]
        conditions=(
            Condition(
                observation_kind="privacy_manifest_present",
                operator="equals",
                value=False,
            ),
        ),
        remediation=Remediation(
            summary=remediation_summary,
            steps=(
                "Create a PrivacyInfo.xcprivacy file at the target root.",
                "Declare required data types.",
            ),
            documentation_url="https://developer.apple.com/documentation/bundleresources/privacy_manifest_files",
        ),
    )


def make_eval_result(
    rule_id: str = "PRIV-IOS-001",
    rule_version: str = "1.0.0",
    triggered: bool = True,
    evidence_status: EvidenceStatus = EvidenceStatus.SUFFICIENT,
    matched_observations: tuple[str, ...] = (),
    gap_reasons: tuple[str, ...] = (),
    skipped: bool = False,
    skip_reason: str | None = None,
    applicability: str = "APPLICABLE",
    applicability_reason: str | None = None,
) -> RuleEvaluationResult:
    """Create a RuleEvaluationResult for testing."""
    return RuleEvaluationResult(
        rule_id=rule_id,
        rule_version=rule_version,
        triggered=triggered,
        evidence_status=evidence_status,
        matched_observations=matched_observations,
        gap_reasons=gap_reasons,
        skipped=skipped,
        skip_reason=skip_reason,
        applicability=applicability,
        applicability_reason=applicability_reason,
    )


def make_scan_result(
    observations: tuple[Observation, ...] = (),
    gaps: tuple[CoverageGap, ...] = (),
    artifact_sha256: str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    scanner_version: str = "0.1.0",
    artifact_kind: str = "ipa",
) -> ScanResult:
    """Create a ScanResult for testing."""
    return ScanResult(
        artifact_sha256=artifact_sha256,
        artifact_kind=artifact_kind,  # type: ignore[arg-type]
        scanner_version=scanner_version,
        observations=observations,
        coverage_gaps=gaps,
        diagnostics=(),
    )


def make_bundle(
    rules: tuple[Rule, ...],
    bundle_id: str = "test-bundle",
    bundle_version: str = "0.1.0",
) -> PolicyBundle:
    """Create a PolicyBundle for testing."""
    return PolicyBundle(
        bundle_id=bundle_id,
        bundle_version=bundle_version,
        created_at="2026-10-18",
        rules=rules,
    )
