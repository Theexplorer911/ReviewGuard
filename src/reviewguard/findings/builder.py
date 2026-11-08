"""Finding builder logic.

Synthesizes a single structured Finding from an evaluated Rule, its
RuleEvaluationResult, and the ScanResult observations.
"""

from __future__ import annotations

from reviewguard.domain.models import Observation
from reviewguard.findings.errors import ObservationResolutionError
from reviewguard.findings.evidence import observation_to_technical_evidence
from reviewguard.findings.fingerprint import compute_finding_id
from reviewguard.findings.models import (
    EvidenceNature,
    Finding,
    FindingStatus,
    PolicyEvidence,
    TechnicalEvidence,
)
from reviewguard.findings.remediation import enrich_remediation
from reviewguard.policy.rule import Condition, EvidenceStatus, Rule, RuleEvaluationResult


_STATIC_SYMBOL_LIMITATION = (
    "Static symbol reference detected; does not prove runtime invocation."
)


def should_produce_finding(
    rule: Rule,
    eval_result: RuleEvaluationResult,
    observations_by_id: dict[str, Observation] | None = None,
) -> tuple[bool, FindingStatus | None]:
    """Determine if an evaluated rule warrants a finding and what its status should be."""
    if eval_result.skipped:
        return False, None

    # Not applicable -> no violation for this requirement
    if getattr(eval_result, "applicability", "APPLICABLE") == "NOT_APPLICABLE":
        return False, None

    if eval_result.triggered:
        # If applicability is unknown, do not produce a confirmed violation
        if getattr(eval_result, "applicability", "APPLICABLE") == "UNKNOWN":
            return True, FindingStatus.INCONCLUSIVE
        if eval_result.evidence_status == EvidenceStatus.SUFFICIENT:
            return True, FindingStatus.CONFIRMED
        return True, FindingStatus.POTENTIAL

    # Not triggered
    if (
        eval_result.evidence_status == EvidenceStatus.PARTIAL
        and rule.evidence_requirement == "REQUIRED"
    ):
        # If the condition was disproved by observed facts (e.g. manifest observed present),
        # technical state is known and compliance is established.
        # Only synthesize INCONCLUSIVE when the relevant observation kinds were missing/unknown.
        if observations_by_id is not None:
            rule_kinds = set()
            for c in rule.conditions:
                if isinstance(c, Condition):
                    rule_kinds.add(c.observation_kind)
                elif hasattr(c, "any_of"):
                    rule_kinds.update(sc.observation_kind for sc in c.any_of)
            has_observed_kind = any(obs.kind in rule_kinds for obs in observations_by_id.values())
            if has_observed_kind:
                return False, None
        return True, FindingStatus.INCONCLUSIVE

    # Clean pass or best-effort / absent non-applicability
    return False, None


def generate_explanation(
    rule: Rule,
    status: FindingStatus,
    limitations: tuple[str, ...],
) -> str:
    """Generate a concise, deterministic explanation for the finding."""
    if status == FindingStatus.CONFIRMED:
        return (
            f"Violation confirmed for rule {rule.rule_id} ({rule.title}): "
            f"{rule.remediation.summary}"
        )
    if status == FindingStatus.POTENTIAL:
        lim_str = ", ".join(limitations) if limitations else "incomplete coverage"
        return (
            f"Potential issue detected for rule {rule.rule_id} ({rule.title}). "
            f"Evidence is partial due to coverage limitations: {lim_str}."
        )
    # INCONCLUSIVE
    lim_str = ", ".join(limitations) if limitations else "coverage gaps or unproven applicability"
    return (
        f"Evaluation inconclusive for rule {rule.rule_id} ({rule.title}). "
        f"Compliance could not be definitively verified due to: {lim_str}."
    )


def build_finding(
    rule: Rule,
    eval_result: RuleEvaluationResult,
    observations_by_id: dict[str, Observation],
) -> Finding | None:
    """Synthesize a Finding for an evaluated rule, or return None if compliant/skipped."""
    warrants_finding, status = should_produce_finding(rule, eval_result, observations_by_id)
    if not warrants_finding or status is None:
        return None

    # Resolve matched observations into TechnicalEvidence
    evidence_list: list[TechnicalEvidence] = []
    for obs_id in eval_result.matched_observations:
        obs = observations_by_id.get(obs_id)
        if obs is None:
            raise ObservationResolutionError(
                observation_id=obs_id,
                detail=f"Rule {rule.rule_id} matched observation ID '{obs_id}' which does not exist in scan observations.",
            )
        evidence_list.append(observation_to_technical_evidence(obs))

    # Sort technical evidence deterministically
    sorted_evidence = tuple(
        sorted(
            evidence_list,
            key=lambda e: (e.source_path, e.locator, e.observation_id),
        )
    )

    # Collect limitations: gap reasons + static symbol notices + unproven applicability
    limitations_set = set(eval_result.gap_reasons)
    if any(e.nature == EvidenceNature.STATIC_SYMBOL_REFERENCE for e in sorted_evidence):
        limitations_set.add(_STATIC_SYMBOL_LIMITATION)
    if getattr(eval_result, "applicability", "APPLICABLE") == "UNKNOWN":
        app_reason = getattr(eval_result, "applicability_reason", None)
        limitations_set.add(app_reason or "requirement applicability unproven")
    sorted_limitations = tuple(sorted(limitations_set))

    # Build policy evidence
    policy_evidence = PolicyEvidence(
        authority=rule.policy_reference.authority,
        document=rule.policy_reference.document,
        section=rule.policy_reference.section,
        url=rule.policy_reference.url,
        rule_title=rule.title,
        rule_version=rule.rule_version,
        catalog_ref=rule.catalog_ref,
    )

    # Enrich remediation
    remediation = enrich_remediation(
        remediation=rule.remediation,
        category=rule.category,
        evidence=sorted_evidence,
    )

    # Compute deterministic fingerprint
    finding_id = compute_finding_id(
        rule_id=rule.rule_id,
        status=status,
        technical_evidence=sorted_evidence,
        limitations=sorted_limitations,
    )

    # Generate diagnostic explanation
    explanation = generate_explanation(
        rule=rule,
        status=status,
        limitations=sorted_limitations,
    )

    return Finding(
        id=finding_id,
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        title=rule.title,
        category=rule.category,
        severity=rule.severity,
        confidence=rule.confidence,
        status=status,
        evidence_status=eval_result.evidence_status,
        explanation=explanation,
        technical_evidence=sorted_evidence,
        policy_evidence=policy_evidence,
        catalog_ref=rule.catalog_ref,
        remediation=remediation,
        limitations=sorted_limitations,
    )

