"""Unit tests for the application external evidence bridge."""

from __future__ import annotations

from pathlib import Path

from reviewguard.application.bridge import enrich_scan_with_external_evidence
from reviewguard.domain.gaps import EXTERNAL_EVIDENCE_MISSING, PARSE_ERROR
from reviewguard.domain.models import CoverageGap, Observation, ScanResult


SAMPLE_VALID_CSV = """Question ID,Response,Response value,Answer requirement,Question label
q_data_collected,,TRUE,REQUIRED,Does your app collect or share user data?
q_location_approx,data_type_location_approx,TRUE,OPTIONAL,Approximate location
q_purpose_analytics,purpose_analytics,TRUE,SINGLE_CHOICE,Analytics purpose
"""

# Incomplete CSV: Required question has blank response
SAMPLE_INCOMPLETE_CSV = """Question ID,Response,Response value,Answer requirement,Question label
q_data_collected,,,REQUIRED,Does your app collect or share user data?
q_location_approx,data_type_location_approx,TRUE,OPTIONAL,Approximate location
"""

# Malformed CSV: Invalid boolean format
SAMPLE_MALFORMED_CSV = """Question ID,Response,Response value,Answer requirement,Question label
q_data_collected,,INVALID_BOOL,REQUIRED,Does your app collect or share user data?
"""


def _make_dummy_scan_result(kind: str = "apk", with_package: bool = True) -> ScanResult:
    obs: list[Observation] = []
    if with_package and kind == "apk":
        obs.append(
            Observation(
                id="obs-pkg",
                kind="package",
                locator="AndroidManifest.xml#manifest@package",
                value="com.example.testapp",
                source_path="AndroidManifest.xml",
                extractor="apk_manifest_core",
                extractor_version="1.0.0",
            )
        )
    return ScanResult(
        artifact_sha256="b" * 64,
        artifact_kind=kind,  # type: ignore[arg-type]
        scanner_version="0.1.0",
        observations=tuple(obs),
        coverage_gaps=(),
        diagnostics=(),
    )


def test_bridge_branch_d_apk_no_csv_injects_missing_gap():
    """Branch D: APK scan with no CSV supplied records external_evidence_missing gap."""
    base = _make_dummy_scan_result(kind="apk")
    result = enrich_scan_with_external_evidence(base, play_data_safety_csv_path=None)

    assert len(result.observations) == len(base.observations)
    gaps = [g for g in result.coverage_gaps if g.locator == "data_safety_declaration"]
    assert len(gaps) == 1
    assert gaps[0].reason == EXTERNAL_EVIDENCE_MISSING


def test_bridge_ios_ignores_data_safety():
    """iOS IPA scan ignores Data Safety CSV processing entirely."""
    base = _make_dummy_scan_result(kind="ipa", with_package=False)
    result = enrich_scan_with_external_evidence(base, play_data_safety_csv_path=None)
    assert result == base


def test_bridge_branch_a_valid_complete_csv_injects_true(tmp_path: Path):
    """Branch A: Valid complete CSV injects data_safety_section_present = True."""
    csv_file = tmp_path / "valid_data_safety.csv"
    csv_file.write_text(SAMPLE_VALID_CSV, encoding="utf-8")

    base = _make_dummy_scan_result(kind="apk", with_package=True)
    result = enrich_scan_with_external_evidence(base, play_data_safety_csv_path=csv_file)

    ds_obs = [o for o in result.observations if o.kind == "data_safety_section_present"]
    assert len(ds_obs) == 1
    assert ds_obs[0].value is True
    assert ds_obs[0].locator == "data_safety_declaration"
    assert ds_obs[0].extractor == "play_data_safety_importer"
    assert len(result.coverage_gaps) == 0


def test_bridge_branch_b_incomplete_csv_injects_false(tmp_path: Path):
    """Branch B: Incomplete CSV injects data_safety_section_present = False."""
    csv_file = tmp_path / "incomplete_data_safety.csv"
    csv_file.write_text(SAMPLE_INCOMPLETE_CSV, encoding="utf-8")

    base = _make_dummy_scan_result(kind="apk", with_package=True)
    result = enrich_scan_with_external_evidence(base, play_data_safety_csv_path=csv_file)

    ds_obs = [o for o in result.observations if o.kind == "data_safety_section_present"]
    assert len(ds_obs) == 1
    assert ds_obs[0].value is False
    assert ds_obs[0].locator == "data_safety_declaration"
    assert ds_obs[0].extractor == "play_data_safety_importer"
    assert len(result.coverage_gaps) == 0


def test_bridge_branch_c_malformed_csv_injects_parse_gap(tmp_path: Path):
    """Branch C: Malformed CSV injects CoverageGap with reason=parse_error."""
    csv_file = tmp_path / "malformed_data_safety.csv"
    csv_file.write_text(SAMPLE_MALFORMED_CSV, encoding="utf-8")

    base = _make_dummy_scan_result(kind="apk", with_package=True)
    result = enrich_scan_with_external_evidence(base, play_data_safety_csv_path=csv_file)

    ds_obs = [o for o in result.observations if o.kind == "data_safety_section_present"]
    assert len(ds_obs) == 0

    ds_gaps = [g for g in result.coverage_gaps if g.locator == "data_safety_declaration"]
    assert len(ds_gaps) == 1
    assert ds_gaps[0].reason == PARSE_ERROR


def test_bridge_missing_file_injects_parse_gap(tmp_path: Path):
    """Unreadable or nonexistent CSV path injects CoverageGap with reason=parse_error."""
    missing_csv = tmp_path / "does_not_exist.csv"
    base = _make_dummy_scan_result(kind="apk", with_package=True)
    result = enrich_scan_with_external_evidence(base, play_data_safety_csv_path=missing_csv)

    ds_gaps = [g for g in result.coverage_gaps if g.locator == "data_safety_declaration"]
    assert len(ds_gaps) == 1
    assert ds_gaps[0].reason == PARSE_ERROR
