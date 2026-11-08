"""Unit tests for Findings Engine orchestrator."""

from __future__ import annotations

from reviewguard.domain.models import CoverageGap
from reviewguard.findings.engine import synthesize_findings
from reviewguard.findings.models import FindingStatus
from reviewguard.policy.engine import evaluate
from reviewguard.policy.loader import load_bundle
from reviewguard.policy.rule import EvidenceStatus
from tests.unit.findings.conftest import (
    make_bundle,
    make_eval_result,
    make_obs,
    make_rule,
    make_scan_result,
)


class TestFindingsEngine:
    def test_sorting_by_severity_rank(self):
        r_info = make_rule("RULE-INFO", severity="INFO", category="info_cat")
        r_crit = make_rule("RULE-CRIT", severity="CRITICAL", category="crit_cat")
        r_med = make_rule("RULE-MED", severity="MEDIUM", category="med_cat")
        r_high = make_rule("RULE-HIGH", severity="HIGH", category="high_cat")

        obs = make_obs("privacy_manifest_present", False, obs_id="obs-1")
        bundle = make_bundle((r_info, r_crit, r_med, r_high))
        scan = make_scan_result(observations=(obs,))

        eval_results = (
            make_eval_result("RULE-INFO", triggered=True, matched_observations=("obs-1",)),
            make_eval_result("RULE-CRIT", triggered=True, matched_observations=("obs-1",)),
            make_eval_result("RULE-MED", triggered=True, matched_observations=("obs-1",)),
            make_eval_result("RULE-HIGH", triggered=True, matched_observations=("obs-1",)),
        )

        res = synthesize_findings(scan, bundle, eval_results)

        assert len(res.findings) == 4
        severities = [f.severity for f in res.findings]
        assert severities == ["CRITICAL", "HIGH", "MEDIUM", "INFO"]

    def test_counts_and_metrics_calculation(self):
        r1 = make_rule("RULE-1", severity="HIGH", category="privacy")
        r2 = make_rule("RULE-2", severity="CRITICAL", category="security")
        r3 = make_rule("RULE-3", severity="LOW", category="privacy", evidence_requirement="REQUIRED")

        obs1 = make_obs("kind-1", False, obs_id="obs-1")
        obs2 = make_obs("kind-2", False, obs_id="obs-2")
        bundle = make_bundle((r1, r2, r3))
        scan = make_scan_result(observations=(obs1, obs2))

        eval_results = (
            make_eval_result("RULE-1", triggered=True, evidence_status=EvidenceStatus.SUFFICIENT, matched_observations=("obs-1",)),
            make_eval_result("RULE-2", triggered=True, evidence_status=EvidenceStatus.PARTIAL, matched_observations=("obs-2",), gap_reasons=("gap-1",)),
            make_eval_result("RULE-3", triggered=False, evidence_status=EvidenceStatus.PARTIAL, matched_observations=(), gap_reasons=("gap-2",)),
        )

        res = synthesize_findings(scan, bundle, eval_results)

        assert res.counts.total == 3
        assert res.counts.confirmed == 1
        assert res.counts.potential == 1
        assert res.counts.inconclusive == 1
        assert res.counts.by_severity["CRITICAL"] == 1
        assert res.counts.by_severity["HIGH"] == 1
        assert res.counts.by_severity["LOW"] == 1
        assert res.counts.by_category["privacy"] == 2
        assert res.counts.by_category["security"] == 1

    def test_integration_with_shipped_bundle_and_policy_engine(self):
        bundle = load_bundle()
        # Create a scan result targeting iOS where privacy_manifest_present = false
        obs = make_obs(
            kind="privacy_manifest_present",
            value=False,
            obs_id="obs-manifest-false",
            locator="Payload/TestApp.app/Info.plist#Privacy",
            source_path="Payload/TestApp.app/Info.plist",
        )
        obs_rr = make_obs(
            kind="required_reason_api_used",
            value=True,
            obs_id="obs-rr-used",
            locator="Payload/TestApp.app/Binary#NSUserDefaults",
            source_path="Payload/TestApp.app/Binary",
        )
        scan = make_scan_result(
            observations=(obs, obs_rr),
            artifact_kind="ipa",
        )

        eval_results = evaluate(scan, bundle)
        findings_res = synthesize_findings(scan, bundle, eval_results)

        # PRIV-IOS-001 should trigger and become a CONFIRMED finding
        ios_findings = [f for f in findings_res.findings if f.rule_id == "PRIV-IOS-001"]
        assert len(ios_findings) == 1
        finding = ios_findings[0]
        assert finding.status == FindingStatus.CONFIRMED
        assert finding.severity == "HIGH"
        assert len(finding.technical_evidence) == 1
        assert finding.technical_evidence[0].observation_id == "obs-manifest-false"
        assert finding.policy_evidence.authority == "Apple"
