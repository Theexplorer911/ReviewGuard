"""Golden snapshot tests — canonical JSON output is locked for each shipped rule.

On first run these tests generate the snapshots.
On subsequent runs they assert the output has not changed.

Strategy: evaluate each rule individually against a synthetic observation set
that is designed to trigger the rule, then lock the canonical JSON of the
RuleEvaluationResult. Any change to rule logic, models, or serialization will
cause a diff here and must be reviewed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from reviewguard.domain.canonical import canonical_json_str
from reviewguard.policy.engine import evaluate
from reviewguard.policy.loader import load_bundle
from tests.unit.policy.conftest import make_observation, make_scan_result

# Snapshots directory — committed to source control.
_SNAPSHOTS_DIR = Path(__file__).parent / "snapshots" / "policy"


def _snapshot_path(rule_id: str) -> Path:
    return _SNAPSHOTS_DIR / f"{rule_id}.json"


def _make_triggering_scan(rule_id: str, platform: str):
    """Return a minimal ScanResult designed to trigger each known rule."""
    if rule_id == "PRIV-IOS-001":
        return make_scan_result(
            observations=[
                make_observation("privacy_manifest_present", False),
                make_observation("required_reason_api_used", True),
            ],
            platform=platform,
        )
    if rule_id == "PRIV-IOS-002":
        return make_scan_result(
            observations=[
                make_observation("required_reason_api_used", True),
                make_observation("required_reason_api_declared", False),
                make_observation("platform_version", "17.0"),
            ],
            platform=platform,
        )
    if rule_id == "PRIV-AND-001":
        return make_scan_result(
            observations=[make_observation("data_safety_section_present", False)],
            platform=platform,
        )
    if rule_id == "SDK-AND-001":
        return make_scan_result(
            observations=[make_observation("targetSdkVersion", 33)],
            platform=platform,
        )
    if rule_id == "PERM-AND-001":
        return make_scan_result(
            observations=[make_observation("uses-permission", "android.permission.ACCESS_FINE_LOCATION")],
            platform=platform,
        )
    if rule_id == "PERM-AND-002":
        return make_scan_result(
            observations=[make_observation("uses-permission", "android.permission.CAMERA")],
            platform=platform,
        )
    if rule_id == "PERM-AND-003":
        return make_scan_result(
            observations=[make_observation("uses-permission", "android.permission.READ_CONTACTS")],
            platform=platform,
        )
    # Fallback: empty scan
    return make_scan_result(platform=platform)


@pytest.fixture(scope="module")
def bundle():
    return load_bundle()


def test_golden_snapshots(bundle):
    """For each rule, evaluate and compare/create snapshot."""
    _SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    failures: list[str] = []

    for rule in bundle.rules:
        platform = "ipa" if "ios" in rule.platforms else "apk"
        scan = _make_triggering_scan(rule.rule_id, platform)
        results = evaluate(scan, bundle)

        # Find the result for this specific rule
        result = next((r for r in results if r.rule_id == rule.rule_id), None)
        assert result is not None

        current_json = canonical_json_str(result.model_dump())
        snap_path = _snapshot_path(rule.rule_id)

        if snap_path.exists():
            expected = snap_path.read_text(encoding="utf-8")
            if current_json != expected:
                failures.append(
                    f"\n--- GOLDEN MISMATCH: {rule.rule_id} ---\n"
                    f"Expected:\n{expected}\n"
                    f"Got:\n{current_json}"
                )
        else:
            # First run: write the snapshot
            snap_path.write_text(current_json, encoding="utf-8")
            print(f"[golden] Created snapshot: {snap_path}")

    if failures:
        pytest.fail("\n".join(failures))
