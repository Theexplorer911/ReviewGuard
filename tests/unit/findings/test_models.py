"""Unit tests for Findings domain models."""

from __future__ import annotations

import json
import pytest
from pydantic import ValidationError

from reviewguard.findings.models import (
    EvidenceNature,
    Finding,
    FindingCounts,
    FindingRemediation,
    FindingsResult,
    FindingStatus,
    PolicyEvidence,
    TechnicalEvidence,
)
from reviewguard.policy.rule import EvidenceStatus


def _create_sample_finding() -> Finding:
    tech = TechnicalEvidence(
        observation_id="obs-1",
        locator="Payload/App.app/Info.plist#PrivacyInfo",
        source_path="Payload/App.app/Info.plist",
        source_offset=128,
        kind="privacy_manifest_present",
        value=False,
        value_truncated=False,
        extractor="plist_extractor",
        extractor_version="1.0.0",
        nature=EvidenceNature.STRUCTURAL_ABSENCE,
    )
    pol = PolicyEvidence(
        authority="Apple",
        document="App Store Review Guidelines",
        section="5.1.2",
        url="https://developer.apple.com/app-store/review/guidelines/#5.1.2",
        rule_title="Privacy Nutrition Label — Missing Data Collection",
        rule_version="1.0.0",
    )
    rem = FindingRemediation(
        summary="Add PrivacyInfo.xcprivacy manifest.",
        steps=("Step 1", "Step 2"),
        documentation_url="https://developer.apple.com/docs",
        affected_paths=("Payload/App.app/Info.plist",),
        fix_automation="deterministic_patch_candidate",
    )
    return Finding(
        id="finding-abc-123",
        rule_id="PRIV-IOS-001",
        rule_version="1.0.0",
        title="Privacy Nutrition Label — Missing Data Collection",
        category="privacy_manifest",
        severity="HIGH",
        confidence="DEFINITIVE",
        status=FindingStatus.CONFIRMED,
        evidence_status=EvidenceStatus.SUFFICIENT,
        explanation="Violation confirmed: missing manifest.",
        technical_evidence=(tech,),
        policy_evidence=pol,
        remediation=rem,
        limitations=(),
    )


class TestFindingModels:
    def test_finding_is_frozen(self):
        finding = _create_sample_finding()
        with pytest.raises(ValidationError):
            finding.title = "New Title"  # type: ignore[misc]

    def test_finding_forbids_extra_fields(self):
        sample = _create_sample_finding()
        data = sample.model_dump()
        data["unexpected_extra_key"] = "bad"
        with pytest.raises(ValidationError):
            Finding(**data)

    def test_technical_evidence_is_frozen_and_forbids_extra(self):
        sample = _create_sample_finding().technical_evidence[0]
        with pytest.raises(ValidationError):
            sample.source_path = "New/Path"  # type: ignore[misc]

        data = sample.model_dump()
        data["unknown"] = 123
        with pytest.raises(ValidationError):
            TechnicalEvidence(**data)

    def test_findings_result_to_canonical_json(self):
        finding = _create_sample_finding()
        counts = FindingCounts(
            total=1,
            confirmed=1,
            potential=0,
            inconclusive=0,
            by_severity={"HIGH": 1, "CRITICAL": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            by_category={"privacy_manifest": 1},
        )
        res = FindingsResult(
            artifact_sha256="a" * 64,
            scanner_version="0.1.0",
            bundle_version="0.1.0",
            findings=(finding,),
            counts=counts,
        )
        canonical = res.to_canonical_json()
        assert isinstance(canonical, str)
        # Must be valid json
        parsed = json.loads(canonical)
        assert parsed["artifact_sha256"] == "a" * 64
        assert parsed["counts"]["total"] == 1
        assert len(parsed["findings"]) == 1
        assert parsed["findings"][0]["id"] == "finding-abc-123"
