"""Unit tests for remediation enrichment."""

from __future__ import annotations

from reviewguard.findings.models import EvidenceNature, TechnicalEvidence
from reviewguard.findings.remediation import (
    determine_fix_automation,
    enrich_remediation,
)
from reviewguard.policy.rule import Remediation


def _make_tech_evidence(
    source_path: str,
    nature: EvidenceNature = EvidenceNature.OBSERVED_FACT,
) -> TechnicalEvidence:
    return TechnicalEvidence(
        observation_id=f"obs-{source_path}",
        locator=f"{source_path}#loc",
        source_path=source_path,
        kind="test_kind",
        value=True,
        extractor="test_ext",
        extractor_version="1.0.0",
        nature=nature,
    )


class TestRemediationEnrichment:
    def test_determine_fix_automation_manifest_candidate(self):
        evidence = (
            _make_tech_evidence("Payload/App.app/Info.plist", EvidenceNature.STRUCTURAL_ABSENCE),
        )
        assert determine_fix_automation("privacy_manifest", evidence) == "deterministic_patch_candidate"

    def test_determine_fix_automation_with_binary_symbol_is_manual(self):
        evidence = (
            _make_tech_evidence("Payload/App.app/Info.plist", EvidenceNature.STRUCTURAL_ABSENCE),
            _make_tech_evidence("Payload/App.app/Binary", EvidenceNature.STATIC_SYMBOL_REFERENCE),
        )
        assert determine_fix_automation("privacy_manifest", evidence) == "manual"

    def test_determine_fix_automation_other_category_is_manual(self):
        evidence = (
            _make_tech_evidence("Payload/App.app/Info.plist", EvidenceNature.OBSERVED_FACT),
        )
        assert determine_fix_automation("general_compliance", evidence) == "manual"

    def test_enrich_remediation_sorts_and_deduplicates_paths(self):
        raw_rem = Remediation(
            summary="Add PrivacyInfo.xcprivacy",
            steps=("Step 1", "Step 2"),
            documentation_url="https://developer.apple.com/docs",
        )
        evidence = (
            _make_tech_evidence("Payload/App.app/Info.plist"),
            _make_tech_evidence("Payload/App.app/Assets.car"),
            _make_tech_evidence("Payload/App.app/Info.plist"),  # duplicate
        )
        enriched = enrich_remediation(raw_rem, "privacy_manifest", evidence)

        assert enriched.summary == raw_rem.summary
        assert enriched.steps == raw_rem.steps
        assert enriched.documentation_url == raw_rem.documentation_url
        assert enriched.affected_paths == (
            "Payload/App.app/Assets.car",
            "Payload/App.app/Info.plist",
        )
        assert enriched.fix_automation == "deterministic_patch_candidate"
