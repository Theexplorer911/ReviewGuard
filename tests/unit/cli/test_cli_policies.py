"""Unit tests for 'reviewguard policies' command."""

from __future__ import annotations

import json
from typer.testing import CliRunner

from reviewguard.cli.main import app

runner = CliRunner()


def test_cli_policies_table():
    result = runner.invoke(app, ["policies"])
    assert result.exit_code == 0
    assert "Active Policies" in result.stdout
    assert "PRIV-IOS-001" in result.stdout
    assert "PRIV-AND-001" in result.stdout


def test_cli_policies_platform_filter():
    res_ios = runner.invoke(app, ["policies", "--platform", "ios"])
    assert res_ios.exit_code == 0
    assert "PRIV-IOS-001" in res_ios.stdout
    assert "PRIV-AND-001" not in res_ios.stdout

    res_and = runner.invoke(app, ["policies", "--platform", "android"])
    assert res_and.exit_code == 0
    assert "PRIV-AND-001" in res_and.stdout
    assert "PRIV-IOS-001" not in res_and.stdout


def test_cli_policies_json():
    result = runner.invoke(app, ["policies", "--json"])
    assert result.exit_code == 0
    rules = json.loads(result.stdout)
    assert isinstance(rules, list)
    rule_ids = {r["rule_id"] for r in rules}
    assert "PRIV-IOS-001" in rule_ids
    assert "PRIV-AND-001" in rule_ids


def test_cli_policies_inspect_rule():
    result = runner.invoke(app, ["policies", "--rule-id", "PRIV-IOS-001"])
    assert result.exit_code == 0
    assert "Policy Specification: PRIV-IOS-001" in result.stdout
    assert "App Store Review Guidelines" in result.stdout


def test_cli_policies_inspect_nonexistent_rule():
    result = runner.invoke(app, ["policies", "--rule-id", "DOES_NOT_EXIST"])
    assert result.exit_code == 2
    assert "not found" in result.stdout

