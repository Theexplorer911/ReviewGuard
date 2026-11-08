"""Data Safety declaration domain models."""

from __future__ import annotations

from enum import Enum
from reviewguard.domain.models import DomainModel
from reviewguard.evidence.models import AppIdentity
from reviewguard.evidence.provenance import EvidenceProvenance


class AnswerRequirement(str, Enum):
    OPTIONAL = "OPTIONAL"
    REQUIRED = "REQUIRED"
    MULTIPLE_CHOICE = "MULTIPLE_CHOICE"
    SINGLE_CHOICE = "SINGLE_CHOICE"
    MAYBE_REQUIRED = "MAYBE_REQUIRED"


class SubmissionStatus(str, Enum):
    UNKNOWN = "UNKNOWN"
    DRAFT = "DRAFT"
    SUBMITTED = "SUBMITTED"


class PublicationStatus(str, Enum):
    UNKNOWN = "UNKNOWN"
    NOT_PUBLISHED = "NOT_PUBLISHED"
    PUBLISHED = "PUBLISHED"


class DataSafetyAnswer(DomainModel):
    """A single answer row in the Google Play Data Safety form."""
    question_id: str
    response_id: str | None = None
    response_value: bool | None = None
    answer_requirement: AnswerRequirement
    question_label: str
    source_row_number: int


class DataSafetyDeclaration(DomainModel):
    """Parsed and structured Google Play Data Safety declaration."""
    app_identity: AppIdentity
    answers: tuple[DataSafetyAnswer, ...]
    taxonomy_version: str = "v1"
    submission_status: SubmissionStatus = SubmissionStatus.UNKNOWN
    publication_status: PublicationStatus = PublicationStatus.UNKNOWN
