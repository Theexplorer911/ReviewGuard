"""Unit tests for newly expanded Android policy rules: SDK-AND-001, PERM-AND-001/002/003."""

from __future__ import annotations

import pytest

from reviewguard.domain.models import Observation, ScanResult
from reviewguard.findings.engine import synthesize_findings
from reviewguard.findings.models import FindingStatus
from reviewguard.policy.engine import evaluate
from reviewguard.policy.loader import load_bundle
from reviewguard.policy.rule import EvidenceStatus


@pytest.fixture(scope="module")
def bundle():
    return load_bundle()


def _make_apk_scan(observations: list[Observation]) -> ScanResult:
    return ScanResult(
        artifact_sha256="f" * 64,
        artifact_kind="apk",
        scanner_version="0.1.0",
        observations=tuple(observations),
        coverage_gaps=(),
        diagnostics=(),
    )


def _obs(kind: str, value: str | int | bool) -> Observation:
    return Observation(
        id=f"obs-{kind}-{value}",
        kind=kind,
        locator=f"test#{kind}",
        value=value,
        source_path="AndroidManifest.xml",
        extractor="test_extractor",
        extractor_version="1.0.0",
    )


class TestSdkAnd001:
    """Tests for SDK-AND-001 (Google Play Target API Level requirement)."""

    def test_target_sdk_below_minimum_triggers_confirmed_finding(self, bundle):
        # Target SDK 33 < 34
        scan = _make_apk_scan([_obs("targetSdkVersion", 33)])
        eval_results = evaluate(scan, bundle)
        r_eval = next(r for r in eval_results if r.rule_id == "SDK-AND-001")

        assert r_eval.triggered is True
        assert r_eval.evidence_status == EvidenceStatus.SUFFICIENT
        assert r_eval.applicability == "APPLICABLE"

        findings = synthesize_findings(scan, bundle, eval_results)
        sdk_findings = [f for f in findings.findings if f.rule_id == "SDK-AND-001"]
        assert len(sdk_findings) == 1
        assert sdk_findings[0].status == FindingStatus.CONFIRMED
        assert sdk_findings[0].severity == "HIGH"
        assert sdk_findings[0].catalog_ref is not None
        assert sdk_findings[0].catalog_ref.catalog == "android_target_sdk"
        assert sdk_findings[0].catalog_ref.entry == "TARGET_SDK_2024"

    def test_target_sdk_at_minimum_is_clean_pass(self, bundle):
        # Target SDK 34 meets requirement
        scan = _make_apk_scan([_obs("targetSdkVersion", 34)])
        eval_results = evaluate(scan, bundle)
        r_eval = next(r for r in eval_results if r.rule_id == "SDK-AND-001")

        assert r_eval.triggered is False
        assert r_eval.evidence_status == EvidenceStatus.SUFFICIENT

        findings = synthesize_findings(scan, bundle, eval_results)
        assert len([f for f in findings.findings if f.rule_id == "SDK-AND-001"]) == 0

    def test_target_sdk_above_minimum_is_clean_pass(self, bundle):
        # Target SDK 35 exceeds requirement
        scan = _make_apk_scan([_obs("targetSdkVersion", 35)])
        eval_results = evaluate(scan, bundle)
        r_eval = next(r for r in eval_results if r.rule_id == "SDK-AND-001")

        assert r_eval.triggered is False
        findings = synthesize_findings(scan, bundle, eval_results)
        assert len([f for f in findings.findings if f.rule_id == "SDK-AND-001"]) == 0


class TestPermAnd001:
    """Tests for PERM-AND-001 (Location Access)."""

    def test_fine_location_triggers_confirmed_finding(self, bundle):
        scan = _make_apk_scan([_obs("uses-permission", "android.permission.ACCESS_FINE_LOCATION")])
        eval_results = evaluate(scan, bundle)
        r_eval = next(r for r in eval_results if r.rule_id == "PERM-AND-001")

        assert r_eval.triggered is True
        assert r_eval.evidence_status == EvidenceStatus.SUFFICIENT

        findings = synthesize_findings(scan, bundle, eval_results)
        perm_findings = [f for f in findings.findings if f.rule_id == "PERM-AND-001"]
        assert len(perm_findings) == 1
        assert perm_findings[0].status == FindingStatus.CONFIRMED
        assert perm_findings[0].severity == "MEDIUM"
        assert perm_findings[0].catalog_ref.entry == "android.permission.ACCESS_FINE_LOCATION"

    def test_unrelated_permission_does_not_trigger(self, bundle):
        scan = _make_apk_scan([_obs("uses-permission", "android.permission.INTERNET")])
        eval_results = evaluate(scan, bundle)
        r_eval = next(r for r in eval_results if r.rule_id == "PERM-AND-001")

        assert r_eval.triggered is False
        findings = synthesize_findings(scan, bundle, eval_results)
        assert len([f for f in findings.findings if f.rule_id == "PERM-AND-001"]) == 0


class TestPermAnd002:
    """Tests for PERM-AND-002 (Camera Access)."""

    def test_camera_triggers_confirmed_finding(self, bundle):
        scan = _make_apk_scan([_obs("uses-permission", "android.permission.CAMERA")])
        eval_results = evaluate(scan, bundle)
        r_eval = next(r for r in eval_results if r.rule_id == "PERM-AND-002")

        assert r_eval.triggered is True
        findings = synthesize_findings(scan, bundle, eval_results)
        perm_findings = [f for f in findings.findings if f.rule_id == "PERM-AND-002"]
        assert len(perm_findings) == 1
        assert perm_findings[0].status == FindingStatus.CONFIRMED
        assert perm_findings[0].severity == "MEDIUM"


class TestPermAnd003:
    """Tests for PERM-AND-003 (Contacts Access)."""

    def test_contacts_triggers_confirmed_finding(self, bundle):
        scan = _make_apk_scan([_obs("uses-permission", "android.permission.READ_CONTACTS")])
        eval_results = evaluate(scan, bundle)
        r_eval = next(r for r in eval_results if r.rule_id == "PERM-AND-003")

        assert r_eval.triggered is True
        findings = synthesize_findings(scan, bundle, eval_results)
        perm_findings = [f for f in findings.findings if f.rule_id == "PERM-AND-003"]
        assert len(perm_findings) == 1
        assert perm_findings[0].status == FindingStatus.CONFIRMED
        assert perm_findings[0].severity == "HIGH"

