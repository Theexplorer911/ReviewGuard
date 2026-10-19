"""Contract tests for Findings Engine."""

from __future__ import annotations

import json

from reviewguard.findings.engine import synthesize_findings
from reviewguard.policy.engine import evaluate
from reviewguard.policy.loader import load_bundle
from tests.unit.findings.conftest import make_obs, make_scan_result


def test_findings_result_canonical_json_determinism():
    bundle = load_bundle()
    obs1 = make_obs(
        kind="privacy_manifest_present",
        value=False,
        obs_id="obs-1",
        source_path="Payload/Test.app/Info.plist",
    )
    obs2 = make_obs(
        kind="required_reason_api_usage",
        value="NSUserDefaults",
        obs_id="obs-2",
        source_path="Payload/Test.app/Binary",
    )
    scan = make_scan_result(observations=(obs1, obs2), artifact_kind="ipa")

    # Run 1
    eval1 = evaluate(scan, bundle)
    findings1 = synthesize_findings(scan, bundle, eval1)
    json1 = findings1.to_canonical_json()

    # Run 2
    eval2 = evaluate(scan, bundle)
    findings2 = synthesize_findings(scan, bundle, eval2)
    json2 = findings2.to_canonical_json()

    # Assert byte-for-byte identity
    assert json1 == json2

    # Verify standard JSON parsing
    parsed = json.loads(json1)
    assert "artifact_sha256" in parsed
    assert "findings" in parsed
    assert "counts" in parsed
