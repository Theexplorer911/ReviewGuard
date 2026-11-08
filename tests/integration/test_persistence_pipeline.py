"""Integration tests for end-to-end scanning, persistence, and historical diffing."""

from __future__ import annotations

from pathlib import Path

import pytest

from reviewguard.application.models import OutputFormat, ScanRequest
from reviewguard.application.service import ScanApplicationService
from reviewguard.persistence.models import HistoryFilter
from reviewguard.persistence.repository import SQLiteRepository
from reviewguard.reporting.models import FindingDiffStatus


@pytest.fixture
def minimal_ipa_path() -> Path:
    p = Path("fixtures/ipa/e2e/missing_manifest.ipa")
    if not p.exists():
        pytest.skip(f"Fixture not found: {p}")
    return p


@pytest.fixture
def privacy_ipa_path() -> Path:
    p = Path("fixtures/ipa/e2e/valid_manifest.ipa")
    if not p.exists():
        pytest.skip(f"Fixture not found: {p}")
    return p


class TestPersistencePipelineIntegration:
    def test_scan_with_persistence_and_diff(self, minimal_ipa_path: Path, privacy_ipa_path: Path, tmp_path: Path):
        db_path = tmp_path / "test_history.db"
        repo = SQLiteRepository(db_path)
        service = ScanApplicationService(repository=repo)

        # 1. First scan (minimal IPA without PrivacyInfo.xcprivacy -> generates PRIV-IOS-001 finding)
        req1 = ScanRequest(
            artifact_path=minimal_ipa_path,
            persist=True,
            output_formats=(OutputFormat.TERMINAL,),
        )
        res1 = service.run_scan(req1)
        assert res1.success is True
        assert res1.persisted_report_id is not None
        assert res1.persisted_scan_id is not None
        report1_id = res1.persisted_report_id

        # Verify persisted state in repository
        assert repo.count_scans() == 1
        assert repo.count_reports() == 1

        loaded_rep1 = repo.get_report(report1_id)
        assert loaded_rep1 is not None
        assert loaded_rep1.metadata.report_id == report1_id
        assert loaded_rep1.verify_integrity() is True
        # minimal IPA should have PRIV-IOS-001
        has_priv_001 = any(f.rule_id == "PRIV-IOS-001" for f in loaded_rep1.findings)
        assert has_priv_001 is True

        # 2. Second scan (with PrivacyInfo.xcprivacy -> PRIV-IOS-001 should be resolved)
        req2 = ScanRequest(
            artifact_path=privacy_ipa_path,
            persist=True,
            output_formats=(OutputFormat.TERMINAL,),
        )
        res2 = service.run_scan(req2)
        assert res2.success is True
        report2_id = res2.persisted_report_id
        assert report2_id is not None

        assert repo.count_scans() == 2
        assert repo.count_reports() == 2

        # 3. Compare reports (historical diff)
        diff = repo.compare_and_save_diff(base_report_id=report1_id, candidate_report_id=report2_id)
        assert diff.base_report_id == report1_id
        assert diff.candidate_report_id == report2_id

        # PRIV-IOS-001 was present in base and absent in candidate -> RESOLVED
        priv_001_diff = next((d for d in diff.finding_diffs if d.rule_id == "PRIV-IOS-001"), None)
        assert priv_001_diff is not None
        assert priv_001_diff.diff_status == FindingDiffStatus.RESOLVED

        # 4. Query history list
        reports_summary = repo.list_reports(HistoryFilter(platform="ios"))
        assert len(reports_summary) == 2
        # Verify ordering (newest first)
        assert reports_summary[0].report_id == report2_id
        assert reports_summary[1].report_id == report1_id

        repo.close()
