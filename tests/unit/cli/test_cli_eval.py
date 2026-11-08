"""Unit tests for 'reviewguard eval' command."""

from __future__ import annotations

import json
from pathlib import Path
from typer.testing import CliRunner

from reviewguard.cli.main import app

runner = CliRunner()


def test_cli_eval_help():
    result = runner.invoke(app, ["eval", "--help"])
    assert result.exit_code == 0
    assert "Run offline ground-truth evaluation harness" in result.stdout


def test_cli_eval_ios_suite():
    result = runner.invoke(app, ["eval", "--platform", "ios"])
    assert result.exit_code == 0
    assert "ReviewGuard Eval Report" in result.stdout
    assert "METRICS SUMMARY" in result.stdout
    assert "F1 Score:" in result.stdout


def test_cli_eval_single_case():
    result = runner.invoke(app, ["eval", "--case", "TC-IOS-PRIV-001-POS"])
    assert result.exit_code == 0
    assert "TC-IOS-PRIV-001-POS" in result.stdout
    assert "Total Cases:     1" in result.stdout


def test_cli_eval_nonexistent_dataset():
    result = runner.invoke(app, ["eval", "--dataset", "does_not_exist.yaml"])
    assert result.exit_code == 2
    assert "not found" in result.stderr


def test_cli_eval_json_output():
    result = runner.invoke(app, ["eval", "--case", "TC-IOS-PRIV-001-POS", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert "run_id" in data
    assert "metrics" in data
    assert data["metrics"]["total_cases"] == 1

