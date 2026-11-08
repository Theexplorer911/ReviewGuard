"""Unit tests for Google Play Data Safety CSV parser and importer."""

from __future__ import annotations

import pytest
from reviewguard.evidence.errors import SchemaValidationError
from reviewguard.evidence.models import AppIdentity
from reviewguard.integrations.google_play.data_safety.csv_parser import PlayDataSafetyCsvParser
from reviewguard.integrations.google_play.data_safety.importer import PlayDataSafetyImporter
from reviewguard.integrations.google_play.data_safety.models import AnswerRequirement


SAMPLE_VALID_CSV = """Question ID,Response,Response value,Answer requirement,Question label
q_data_collected,,TRUE,REQUIRED,Does your app collect or share user data?
q_location_approx,data_type_location_approx,TRUE,OPTIONAL,Approximate location
q_location_precise,data_type_location_precise,FALSE,OPTIONAL,Precise location
q_purpose_analytics,purpose_analytics,TRUE,SINGLE_CHOICE,Analytics purpose
"""

SAMPLE_INVALID_ROW_CSV = """Question ID,Response,Response value,Answer requirement,Question label
q_data_collected,,INVALID_BOOL,REQUIRED,Does your app collect or share user data?
"""

SAMPLE_SINGLE_CHOICE_CONFLICT_CSV = """Question ID,Response,Response value,Answer requirement,Question label
q_purpose,choice_1,TRUE,SINGLE_CHOICE,Choice 1
q_purpose,choice_2,TRUE,SINGLE_CHOICE,Choice 2
"""


def test_csv_parser_valid():
    parser = PlayDataSafetyCsvParser()
    answers = parser.parse_bytes(SAMPLE_VALID_CSV.encode("utf-8"))
    assert len(answers) == 4
    assert answers[0].question_id == "q_data_collected"
    assert answers[0].response_value is True
    assert answers[0].answer_requirement == AnswerRequirement.REQUIRED
    assert answers[2].response_value is False


def test_csv_parser_rejects_malformed_boolean():
    parser = PlayDataSafetyCsvParser()
    with pytest.raises(SchemaValidationError) as exc:
        parser.parse_bytes(SAMPLE_INVALID_ROW_CSV.encode("utf-8"))
    assert "Invalid Response value" in str(exc.value)


def test_importer_creates_external_record():
    importer = PlayDataSafetyImporter()
    app = AppIdentity(package_name="com.example.app")
    record = importer.import_from_bytes(SAMPLE_VALID_CSV.encode("utf-8"), app_identity=app)

    assert record.app_identity.package_name == "com.example.app"
    assert record.evidence_kind == "google_play.data_safety.declaration"
    assert record.completeness == "COMPLETE"
    assert record.provenance.source_type == "play_console_csv"
    assert record.provenance.verification_status == "user_uploaded_unverified"
    assert record.provenance.original_content_sha256 is not None
    assert record.evidence_id.startswith("ext-ds-")


def test_importer_detects_single_choice_conflict():
    importer = PlayDataSafetyImporter()
    app = AppIdentity(package_name="com.example.app")
    record = importer.import_from_bytes(SAMPLE_SINGLE_CHOICE_CONFLICT_CSV.encode("utf-8"), app_identity=app)
    assert record.completeness == "PARTIAL"
