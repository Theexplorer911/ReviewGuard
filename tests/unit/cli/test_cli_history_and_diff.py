"""Unit tests for 'reviewguard history' and 'reviewguard diff' CLI commands."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from reviewguard.cli.main import app
from reviewguard.persistence.repository import SQLiteRepository
from tests.unit.evaluation.test_matcher_and_detection import _make_dummy_finding
from tests.unit.persistence.test_repository import _make_dummy_report

runner = CliRunner()


class TestCliHistoryAndDiff:
    def test_history_empty_database(self, tmp_path: Path):
        db_path = tmp_path / "empty.db"
        result = runner.invoke(app, ["history", "--db", str(db_path)])
        assert result.exit_code == 0
        assert "No compliance scan history found" in result.output

    def test_history_with_records(self, tmp_path: Path):
        db_path = tmp_path / "records.db"
        repo = SQLiteRepository(db_path)

        f1 = _make_dummy_finding("PRIV-IOS-001")
        report = _make_dummy_report("rep-hist-1", "scan-hist-1", (f1,), sha="a" * 64, platform="ios")
        repo.save_report(report)
        repo.close()

        result = runner.invoke(app, ["history", "--db", str(db_path)])
        assert result.exit_code == 0
        assert "rep-hist-1" in result.output
        assert "IOS" in result.output

    def test_diff_command_success(self, tmp_path: Path):
        db_path = tmp_path / "diff.db"
        repo = SQLiteRepository(db_path)

        f1 = _make_dummy_finding("PRIV-IOS-001")
        f2 = _make_dummy_finding("PRIV-IOS-002")

        base = _make_dummy_report("rep-base", "scan-base", (f1,), sha="1" * 64, platform="ios")
        cand = _make_dummy_report("rep-cand", "scan-cand", (f2,), sha="2" * 64, platform="ios")

        repo.save_report(base)
        repo.save_report(cand)
        repo.close()

        result = runner.invoke(app, ["diff", "rep-base", "rep-cand", "--db", str(db_path)])
        assert result.exit_code == 0
        assert "Historical Compliance Diff" in result.output
        assert "rep-base" in result.output
        assert "rep-cand" in result.output
        assert "RESOLVED" in result.output
        assert "NEW REGRESSION" in result.output

    def test_diff_command_missing_report(self, tmp_path: Path):
        db_path = tmp_path / "missing.db"
        result = runner.invoke(app, ["diff", "rep-missing-1", "rep-missing-2", "--db", str(db_path)])
        assert result.exit_code == 2
        assert "Report Not Found" in result.output

