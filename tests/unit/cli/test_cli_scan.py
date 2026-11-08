"""Unit tests for 'reviewguard scan' command."""

from __future__ import annotations

from pathlib import Path
from typer.testing import CliRunner

from reviewguard.cli.main import app

runner = CliRunner()

_VALID_IPA = Path("fixtures/ipa/e2e/valid_manifest.ipa")
_MISSING_IPA = Path("fixtures/ipa/e2e/missing_manifest.ipa")
_COMPLEX_APK = Path("fixtures/apk/e2e/complex_valid.apk")
_MALFORMED_APK = Path("fixtures/apk/e2e/malformed_manifest.apk")

_SAMPLE_CSV = """Question ID,Response,Response value,Answer requirement,Question label
q_data_collected,,TRUE,REQUIRED,Does your app collect or share user data?
q_location_approx,data_type_location_approx,TRUE,OPTIONAL,Approximate location
q_purpose_analytics,purpose_analytics,TRUE,SINGLE_CHOICE,Analytics purpose
"""

_INCOMPLETE_CSV = """Question ID,Response,Response value,Answer requirement,Question label
q_data_collected,,,REQUIRED,Does your app collect or share user data?
"""


def test_cli_scan_no_arguments_displays_help():
    result = runner.invoke(app, ["scan"])
    assert result.exit_code == 2
    assert "Missing argument" in result.stderr or "Usage:" in result.stderr


def test_cli_scan_nonexistent_file():
    result = runner.invoke(app, ["scan", "ghost_file.ipa"])
    assert result.exit_code in (2, 10)
    assert "does not exist" in result.stderr or "ghost_file.ipa" in result.stderr or "ghost_file.ipa" in result.stdout


def test_cli_scan_invalid_format():
    assert _VALID_IPA.exists()
    result = runner.invoke(app, ["scan", str(_VALID_IPA), "--format", "invalid_fmt"])
    assert result.exit_code == 2
    assert "Invalid output format" in result.stderr or "Invalid output format" in result.stdout


def test_cli_scan_valid_ipa():
    assert _VALID_IPA.exists()
    result = runner.invoke(app, ["scan", str(_VALID_IPA)])
    assert result.exit_code == 0
    assert "ReviewGuard Compliance Report" in result.stdout
    assert "valid_manifest.ipa" in result.stdout
    assert "Integrity Hash:" in result.stdout


def test_cli_scan_export_formats(tmp_path: Path):
    assert _VALID_IPA.exists()
    out_dir = tmp_path / "cli_exports"
    result = runner.invoke(
        app,
        [
            "scan",
            str(_VALID_IPA),
            "-f",
            "json",
            "-f",
            "markdown",
            "-f",
            "html",
            "-o",
            str(out_dir),
        ],
    )
    assert result.exit_code == 0
    assert "Exported Reports:" in result.stdout
    assert (out_dir / "valid_manifest_compliance_report.json").exists()
    assert (out_dir / "valid_manifest_compliance_report.md").exists()
    assert (out_dir / "valid_manifest_compliance_report.html").exists()


def test_cli_scan_quiet_suppresses_output():
    assert _VALID_IPA.exists()
    result = runner.invoke(app, ["scan", str(_VALID_IPA), "--quiet"])
    assert result.exit_code == 0
    assert "ReviewGuard Compliance Report" not in result.stdout


def test_cli_scan_with_data_safety_csv(tmp_path: Path):
    assert _COMPLEX_APK.exists()
    csv_file = tmp_path / "data_safety.csv"
    csv_file.write_text(_SAMPLE_CSV, encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "scan",
            str(_COMPLEX_APK),
            "--play-data-safety",
            str(csv_file),
        ],
    )
    assert result.exit_code == 0
    assert "ReviewGuard Compliance Report" in result.stdout


def test_cli_scan_malformed_apk_exits_with_worker_code():
    assert _MALFORMED_APK.exists()
    result = runner.invoke(app, ["scan", str(_MALFORMED_APK)])
    assert result.exit_code == 23
    assert "E_MANIFEST_UNREADABLE" in result.stderr


def test_cli_scan_android_without_data_safety_displays_tip():
    assert _COMPLEX_APK.exists()
    result = runner.invoke(app, ["scan", str(_COMPLEX_APK)])
    assert result.exit_code == 0
    assert "Google Play Data Safety declaration was not supplied" in result.stdout


def test_cli_scan_incomplete_data_safety_fails_with_fail_on_confirmed(tmp_path: Path):
    assert _COMPLEX_APK.exists()
    csv_file = tmp_path / "incomplete.csv"
    csv_file.write_text(_INCOMPLETE_CSV, encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "scan",
            str(_COMPLEX_APK),
            "--play-data-safety",
            str(csv_file),
            "--fail-on-confirmed",
        ],
    )
    assert result.exit_code == 1
    assert "PRIV-AND-001" in result.stdout
    assert "CONFIRMED" in result.stdout
