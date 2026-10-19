"""Unit tests for evaluation matcher and detection metrics."""

from __future__ import annotations

import pytest

from reviewguard.evaluation.comparators.detection import calculate_metrics
from reviewguard.evaluation.comparators.matcher import align_findings
from reviewguard.evaluation.models import (
    DiagnosticTrace,
    EvaluationCaseResult,
    ExpectedFinding,
    FindingAlignment,
)
from reviewguard.findings.models import (
    EvidenceNature,
    Finding,
    FindingRemediation,
    FindingStatus,
    PolicyEvidence,
    TechnicalEvidence,
)
from reviewguard.policy.rule import EvidenceStatus


def _make_dummy_finding(
    rule_id: str = "PRIV-IOS-001",
    severity: str = "HIGH",
    status: FindingStatus = FindingStatus.CONFIRMED,
    locator: str = "test.locator",
    remediation_summary: str = "Add PrivacyInfo.xcprivacy file",
) -> Finding:
    tech = TechnicalEvidence(
        observation_id="obs-1",
        locator=locator,
        source_path="Payload/App.app/Info.plist",
        kind="kind",
        value=False,
        extractor="ext",
        extractor_version="1.0.0",
        nature=EvidenceNature.STRUCTURAL_ABSENCE,
    )
    pol = PolicyEvidence(
        authority="Apple",
        document="Doc",
        section="1.0",
        url="http://example.com",
        rule_title="Title",
        rule_version="1.0.0",
    )
    rem = FindingRemediation(
        summary=remediation_summary,
        steps=("Step 1",),
        documentation_url="http://docs",
        affected_paths=("Payload/App.app/Info.plist",),
        fix_automation="manual",
    )
    return Finding(
        id="f-1",
        rule_id=rule_id,
        rule_version="1.0.0",
        title="Title",
        category="cat",
        severity=severity,  # type: ignore[arg-type]
        confidence="DEFINITIVE",
        status=status,
        evidence_status=EvidenceStatus.SUFFICIENT,
        explanation="Exp",
        technical_evidence=(tech,),
        policy_evidence=pol,
        remediation=rem,
        limitations=(),
    )


class TestMatcher:
    def test_exact_match(self):
        exp = ExpectedFinding(
            rule_id="PRIV-IOS-001",
            status=FindingStatus.CONFIRMED,
            severity="HIGH",
            expected_locators=("test.locator",),
            remediation_contains=("PrivacyInfo.xcprivacy",),
        )
        actual = _make_dummy_finding()

        alignments = align_findings([exp], [actual])

        assert len(alignments) == 1
        al = alignments[0]
        assert al.alignment_status == "MATCHED"
        assert al.severity_match is True
        assert al.evidence_match is True
        assert al.remediation_match is True
        assert len(al.error_details) == 0

    def test_missing_finding_false_negative(self):
        exp = ExpectedFinding(rule_id="PRIV-IOS-001")
        alignments = align_findings([exp], [])

        assert len(alignments) == 1
        assert alignments[0].alignment_status == "MISSING"

    def test_unexpected_finding_false_positive(self):
        actual = _make_dummy_finding(rule_id="UNEXPECTED-001")
        alignments = align_findings([], [actual])

        assert len(alignments) == 1
        assert alignments[0].alignment_status == "UNEXPECTED"

    def test_severity_mismatch(self):
        exp = ExpectedFinding(rule_id="PRIV-IOS-001", severity="CRITICAL")
        actual = _make_dummy_finding(severity="HIGH")

        alignments = align_findings([exp], [actual])
        assert len(alignments) == 1
        assert alignments[0].alignment_status == "MATCHED"
        assert alignments[0].severity_match is False
        assert any("Severity mismatch" in err for err in alignments[0].error_details)

    def test_evidence_locator_mismatch(self):
        exp = ExpectedFinding(rule_id="PRIV-IOS-001", expected_locators=("missing.locator",))
        actual = _make_dummy_finding(locator="other.locator")

        alignments = align_findings([exp], [actual])
        assert len(alignments) == 1
        assert alignments[0].alignment_status == "MATCHED"
        assert alignments[0].evidence_match is False
        assert any("Missing expected locator" in err for err in alignments[0].error_details)

    def test_remediation_keyword_mismatch(self):
        exp = ExpectedFinding(rule_id="PRIV-IOS-001", remediation_contains=("RequiredKeyword",))
        actual = _make_dummy_finding(remediation_summary="Generic summary without that word")

        alignments = align_findings([exp], [actual])
        assert len(alignments) == 1
        assert alignments[0].alignment_status == "MATCHED"
        assert alignments[0].remediation_match is False
        assert any("Remediation missing expected keyword" in err for err in alignments[0].error_details)


class TestDetectionMetrics:
    def test_perfect_metrics(self):
        al = FindingAlignment(
            expected=ExpectedFinding(rule_id="R1"),
            actual=_make_dummy_finding("R1"),
            alignment_status="MATCHED",
            severity_match=True,
            evidence_match=True,
            remediation_match=True,
        )
        case_res = EvaluationCaseResult(case_id="C1", passed=True, alignments=(al,))
        metrics = calculate_metrics([case_res])

        assert metrics.true_positives == 1
        assert metrics.false_positives == 0
        assert metrics.false_negatives == 0
        assert metrics.precision == 1.0
        assert metrics.recall == 1.0
        assert metrics.f1_score == 1.0
        assert metrics.total_cases == 1
        assert metrics.passed_cases == 1

    def test_false_positive_and_false_negative_metrics(self):
        al_fp = FindingAlignment(actual=_make_dummy_finding("FP"), alignment_status="UNEXPECTED")
        al_fn = FindingAlignment(expected=ExpectedFinding(rule_id="FN"), alignment_status="MISSING")
        case_res = EvaluationCaseResult(case_id="C1", passed=False, alignments=(al_fp, al_fn))
        metrics = calculate_metrics([case_res])

        assert metrics.true_positives == 0
        assert metrics.false_positives == 1
        assert metrics.false_negatives == 1
        assert metrics.precision == 0.0
        assert metrics.recall == 0.0
        assert metrics.f1_score == 0.0
        assert metrics.failed_cases == 1
