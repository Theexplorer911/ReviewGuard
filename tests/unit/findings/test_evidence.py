"""Unit tests for technical evidence resolution and classification."""

from __future__ import annotations

from reviewguard.domain.models import Observation
from reviewguard.findings.evidence import (
    classify_evidence_nature,
    observation_to_technical_evidence,
)
from reviewguard.findings.models import EvidenceNature


class TestEvidenceClassification:
    def test_classify_structural_absence(self):
        assert (
            classify_evidence_nature("privacy_manifest_present", False)
            == EvidenceNature.STRUCTURAL_ABSENCE
        )
        assert (
            classify_evidence_nature("code_signature_exists", False)
            == EvidenceNature.STRUCTURAL_ABSENCE
        )

    def test_classify_static_symbol_reference(self):
        assert (
            classify_evidence_nature("required_reason_api_usage", "NSUserDefaults")
            == EvidenceNature.STATIC_SYMBOL_REFERENCE
        )
        assert (
            classify_evidence_nature("symbol_reference", "stat")
            == EvidenceNature.STATIC_SYMBOL_REFERENCE
        )
        assert (
            classify_evidence_nature("method_invocation", "getDeviceId")
            == EvidenceNature.STATIC_SYMBOL_REFERENCE
        )

    def test_classify_observed_fact(self):
        assert (
            classify_evidence_nature("privacy_manifest_present", True)
            == EvidenceNature.OBSERVED_FACT
        )
        assert (
            classify_evidence_nature("bundle_identifier", "com.example.app")
            == EvidenceNature.OBSERVED_FACT
        )
        assert (
            classify_evidence_nature("min_sdk_version", 26)
            == EvidenceNature.OBSERVED_FACT
        )

    def test_observation_to_technical_evidence(self):
        obs = Observation(
            id="obs-xyz-789",
            kind="required_reason_api_usage",
            locator="Payload/App.app/AppBinary#NSUserDefaults",
            value="NSUserDefaults",
            value_truncated=False,
            source_path="Payload/App.app/AppBinary",
            source_offset=4096,
            extractor="binary_symbol_detector",
            extractor_version="0.1.0",
        )
        tech = observation_to_technical_evidence(obs)

        assert tech.observation_id == "obs-xyz-789"
        assert tech.locator == "Payload/App.app/AppBinary#NSUserDefaults"
        assert tech.source_path == "Payload/App.app/AppBinary"
        assert tech.source_offset == 4096
        assert tech.kind == "required_reason_api_usage"
        assert tech.value == "NSUserDefaults"
        assert tech.value_truncated is False
        assert tech.extractor == "binary_symbol_detector"
        assert tech.extractor_version == "0.1.0"
        assert tech.nature == EvidenceNature.STATIC_SYMBOL_REFERENCE
