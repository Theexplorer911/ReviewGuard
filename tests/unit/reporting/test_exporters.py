"""Unit tests for reporting exporters (JSON, Markdown, HTML, Image Card SVG, Terminal)."""

from __future__ import annotations

import json
import pytest

from reviewguard.findings.models import (
    FindingCounts,
    FindingsResult,
)
from reviewguard.policy.loader import load_bundle
from reviewguard.reporting.assembler import assemble_compliance_report
from reviewguard.reporting.exporters import (
    export_html,
    export_image_card_svg,
    export_json,
    export_markdown,
    export_terminal,
)
from tests.unit.evaluation.test_matcher_and_detection import _make_dummy_finding
from tests.unit.findings.conftest import make_scan_result


@pytest.fixture
def sample_report():
    bundle = load_bundle()
    f1 = _make_dummy_finding("PRIV-IOS-001", severity="HIGH", locator="Payload/App.app/Info.plist#Privacy")
    f2 = _make_dummy_finding("PRIV-IOS-002", severity="CRITICAL", locator="Payload/App.app/Binary#NSUserDefaults")

    counts = FindingCounts(
        total=2,
        confirmed=2,
        potential=0,
        inconclusive=0,
        by_severity={"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        by_category={"privacy_manifest": 1, "required_reason_api": 1},
    )
    scan = make_scan_result(observations=(), gaps=(), artifact_kind="ipa")
    findings_res = FindingsResult(
        artifact_sha256=scan.artifact_sha256,
        scanner_version="0.1.0",
        bundle_version=bundle.bundle_version,
        findings=(f2, f1),  # CRITICAL then HIGH
        counts=counts,
    )
    return assemble_compliance_report(scan, findings_res, bundle, artifact_name="SampleApp.ipa")


class TestExporters:
    def test_json_exporter(self, sample_report):
        json_str = export_json(sample_report)
        parsed = json.loads(json_str)
        assert parsed["metadata"]["artifact_name"] == "SampleApp.ipa"
        assert len(parsed["findings"]) == 2
        assert parsed["counts"]["total"] == 2

    def test_markdown_exporter(self, sample_report):
        md = export_markdown(sample_report)

        assert "# ReviewGuard Compliance Report — SampleApp.ipa" in md
        assert "> [!CAUTION]" in md  # Critical finding triggers CAUTION alert
        assert "| **Report ID** |" in md
        assert "PRIV-IOS-001" in md
        assert "PRIV-IOS-002" in md
        assert "- [ ] Step 1" in md  # Remediation checklist
        assert "Payload/App.app/Info.plist#Privacy" in md  # Evidence locator
        assert "Audit Verification" in md

    def test_html_exporter_air_gap_and_print_rules(self, sample_report):
        html_doc = export_html(sample_report)

        assert "<!DOCTYPE html>" in html_doc
        assert "ReviewGuard Compliance Report" in html_doc
        assert "SampleApp.ipa" in html_doc
        assert "PRIV-IOS-001" in html_doc
        assert "PRIV-IOS-002" in html_doc

        # Air-gap guarantee: zero external remote script or stylesheet tags
        assert "<script src=\"http" not in html_doc
        assert "<link rel=\"stylesheet\" href=\"http" not in html_doc

        # Print / PDF export capabilities
        assert "@media print" in html_doc
        assert "break-inside: avoid" in html_doc
        assert "window.print()" in html_doc

    def test_image_card_svg_exporter(self, sample_report):
        svg = export_image_card_svg(sample_report)

        assert "<svg" in svg
        assert "viewBox=\"0 0 1200 630\"" in svg
        assert "REVIEWGUARD" in svg
        assert "ACTION REQUIRED" in svg  # Critical/High findings
        assert "SampleApp.ipa" in svg
        assert "</svg>" in svg

    def test_terminal_exporter(self, sample_report):
        term = export_terminal(sample_report)

        assert "ReviewGuard Compliance Report — SampleApp.ipa" in term
        assert "PRIV-IOS-001" in term
        assert "PRIV-IOS-002" in term
        assert "Remediation:" in term
        assert "Integrity Hash:" in term
