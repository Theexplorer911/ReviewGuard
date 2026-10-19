"""Dataset loader and validator for ground-truth evaluation cases.

Loads versioned YAML datasets from evaluation/datasets/ and deserializes
them into validated EvaluationCase domain models.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from reviewguard.domain.models import CoverageGap, Observation, ScanResult
from reviewguard.evaluation.models import (
    EvaluationCase,
    ExpectedFinding,
    FixtureType,
)
from reviewguard.findings.models import FindingStatus
from reviewguard.reporting.models import ReportStatus


class DatasetLoadError(Exception):
    """Raised when an evaluation dataset YAML file fails to load or validate."""


def _parse_expected_finding(raw: dict[str, Any]) -> ExpectedFinding:
    """Parse raw dictionary into an ExpectedFinding model."""
    status_str = raw.get("status", "CONFIRMED")
    return ExpectedFinding(
        rule_id=raw["rule_id"],
        status=FindingStatus(status_str),
        severity=raw.get("severity", "HIGH"),
        expected_locators=tuple(raw.get("expected_locators", ())),
        expected_affected_paths=tuple(raw.get("expected_affected_paths", ())),
        remediation_contains=tuple(raw.get("remediation_contains", ())),
    )


def _parse_inline_scan_result(raw: dict[str, Any] | None) -> ScanResult | None:
    """Parse optional inline scan result from dataset YAML."""
    if not raw:
        return None

    obs_list = [
        Observation(
            id=o.get("id", f"obs-{o['kind']}"),
            kind=o["kind"],
            locator=o.get("locator", "default.locator"),
            value=o.get("value"),
            value_truncated=o.get("value_truncated", False),
            source_path=o.get("source_path", "Payload/App.app/Info.plist"),
            extractor=o.get("extractor", "test_extractor"),
            extractor_version=o.get("extractor_version", "1.0.0"),
        )
        for o in raw.get("observations", [])
    ]

    gaps_list = [
        CoverageGap(locator=g["locator"], reason=g["reason"])
        for g in raw.get("coverage_gaps", [])
    ]

    return ScanResult(
        artifact_sha256=raw.get("artifact_sha256", "0" * 64),
        artifact_kind=raw.get("artifact_kind", "ipa"),
        scanner_version=raw.get("scanner_version", "0.1.0"),
        observations=tuple(obs_list),
        coverage_gaps=tuple(gaps_list),
        diagnostics=(),
    )


def parse_evaluation_case(raw: dict[str, Any]) -> EvaluationCase:
    """Parse and validate a raw evaluation case mapping."""
    try:
        exp_findings = tuple(_parse_expected_finding(f) for f in raw.get("expected_findings", []))
        fixture_type = FixtureType(raw.get("fixture_type", "OBSERVATIONS"))
        inline_scan = _parse_inline_scan_result(raw.get("inline_scan_result"))

        report_status_str = raw.get("expected_report_status", "COMPLETED")
        expected_status = ReportStatus(report_status_str)

        return EvaluationCase(
            case_id=raw["case_id"],
            suite=raw.get("suite", "general"),
            platform=raw.get("platform", "ios"),
            fixture_type=fixture_type,
            fixture_path=raw.get("fixture_path"),
            fixture_sha256=raw.get("fixture_sha256"),
            inline_scan_result=inline_scan,
            expected_findings=exp_findings,
            expected_report_status=expected_status,
            expected_gap_reasons=tuple(raw.get("expected_gap_reasons", ())),
            description=raw.get("description", ""),
            provenance=raw.get("provenance", ""),
        )
    except (KeyError, ValueError, ValidationError) as exc:
        raise DatasetLoadError(
            f"Failed to parse evaluation case '{raw.get('case_id', '<unknown>')}': {exc}"
        ) from exc


def load_dataset(dataset_path: str | Path) -> tuple[EvaluationCase, ...]:
    """Load a versioned evaluation dataset YAML file."""
    path = Path(dataset_path)
    if not path.is_file():
        raise DatasetLoadError(f"Dataset file not found: {path}")

    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise DatasetLoadError(f"YAML parsing error in {path}: {exc}") from exc

    if not isinstance(data, dict) or "cases" not in data:
        raise DatasetLoadError(f"Invalid dataset structure in {path}: expected top-level 'cases' key.")

    raw_cases = data["cases"]
    if not isinstance(raw_cases, list):
        raise DatasetLoadError(f"Expected 'cases' to be a list in {path}")

    cases = tuple(parse_evaluation_case(c) for c in raw_cases)
    return cases
