"""Two-phase comparator and finding alignment.

Phase 1: Align findings by rule ID and locator disambiguation (identifies TP, FP, FN).
Phase 2: Independent attribute validation on aligned findings (severity, evidence, remediation).
"""

from __future__ import annotations

from typing import Sequence

from reviewguard.findings.models import Finding
from reviewguard.evaluation.models import (
    EvaluationCase,
    ExpectedFinding,
    FindingAlignment,
)
from reviewguard.reporting.models import ComplianceReport


def _finding_matches_expected_hint(finding: Finding, expected: ExpectedFinding) -> bool:
    """Disambiguate multiple findings of the same rule using locators or paths."""
    if not expected.expected_locators and not expected.expected_affected_paths:
        return True

    actual_locators = {e.locator for e in finding.technical_evidence}
    if any(loc in actual_locators for loc in expected.expected_locators):
        return True

    actual_paths = set(finding.remediation.affected_paths)
    if any(p in actual_paths for p in expected.expected_affected_paths):
        return True

    return False


def align_findings(
    expected_findings: Sequence[ExpectedFinding],
    actual_findings: Sequence[Finding],
) -> tuple[FindingAlignment, ...]:
    """Execute two-phase alignment between expected ground truth and actual findings."""
    remaining_actual = list(actual_findings)
    alignments: list[FindingAlignment] = []

    # Phase 1: Match expected findings to candidate actual findings
    for expected in expected_findings:
        matching_rule_indices = [
            i for i, a in enumerate(remaining_actual) if a.rule_id == expected.rule_id
        ]

        matched_idx: int | None = None
        if len(matching_rule_indices) == 1:
            matched_idx = matching_rule_indices[0]
        elif len(matching_rule_indices) > 1:
            for idx in matching_rule_indices:
                if _finding_matches_expected_hint(remaining_actual[idx], expected):
                    matched_idx = idx
                    break
            if matched_idx is None:
                matched_idx = matching_rule_indices[0]

        if matched_idx is not None:
            actual = remaining_actual.pop(matched_idx)

            # Phase 2: Attribute verification on matched finding
            errors: list[str] = []

            # Status check
            if actual.status != expected.status:
                errors.append(f"Status mismatch: expected {expected.status.value}, got {actual.status.value}")

            # Severity check
            severity_match = (actual.severity == expected.severity)
            if not severity_match:
                errors.append(f"Severity mismatch: expected {expected.severity}, got {actual.severity}")

            # Evidence check
            actual_locators = {e.locator for e in actual.technical_evidence}
            evidence_match = True
            for exp_loc in expected.expected_locators:
                if exp_loc not in actual_locators:
                    evidence_match = False
                    errors.append(f"Missing expected locator in evidence: '{exp_loc}'")

            # Remediation check
            remediation_text = (
                actual.remediation.summary + " " + " ".join(actual.remediation.steps)
            ).lower()
            remediation_match = True
            for keyword in expected.remediation_contains:
                if keyword.lower() not in remediation_text:
                    remediation_match = False
                    errors.append(f"Remediation missing expected keyword: '{keyword}'")

            alignments.append(
                FindingAlignment(
                    expected=expected,
                    actual=actual,
                    alignment_status="MATCHED",
                    severity_match=severity_match,
                    evidence_match=evidence_match,
                    remediation_match=remediation_match,
                    error_details=tuple(errors),
                )
            )
        else:
            # Expected finding was not produced -> False Negative
            alignments.append(
                FindingAlignment(
                    expected=expected,
                    actual=None,
                    alignment_status="MISSING",
                    severity_match=False,
                    evidence_match=False,
                    remediation_match=False,
                    error_details=(f"Expected finding for rule '{expected.rule_id}' was not generated.",),
                )
            )

    # Any remaining actual findings are unexpected -> False Positives
    for unexpected_actual in remaining_actual:
        alignments.append(
            FindingAlignment(
                expected=None,
                actual=unexpected_actual,
                alignment_status="UNEXPECTED",
                severity_match=False,
                evidence_match=False,
                remediation_match=False,
                error_details=(f"Unexpected finding generated for rule '{unexpected_actual.rule_id}'.",),
            )
        )

    return tuple(alignments)
