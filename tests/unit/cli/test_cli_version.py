"""Unit tests for 'reviewguard version' command."""

from __future__ import annotations

import json
from typer.testing import CliRunner

from reviewguard.cli.main import app

runner = CliRunner()


def test_cli_global_version_flag():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "ReviewGuard scanner v" in result.stdout


def test_cli_version_command_panel():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "ReviewGuard Engine Provenance" in result.stdout
    assert "Scanner Core:" in result.stdout
    assert "Policy Bundle:" in result.stdout
    assert "Sandbox Driver:" in result.stdout


def test_cli_version_command_json():
    result = runner.invoke(app, ["version", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert "scanner_version" in data
    assert "policy_bundle_version" in data
    assert "sandbox_driver" in data
    assert data["loaded_rules"] >= 3

