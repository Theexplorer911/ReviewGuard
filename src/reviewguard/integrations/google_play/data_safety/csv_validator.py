"""Google Play Data Safety CSV answer requirement validator."""

from __future__ import annotations

from reviewguard.domain.models import DomainModel
from reviewguard.integrations.google_play.data_safety.models import (
    AnswerRequirement,
    DataSafetyAnswer,
)


class ValidationReport(DomainModel):
    accepted: bool
    completeness: str  # COMPLETE, PARTIAL, REJECTED
    errors: tuple[str, ...]
    warnings: tuple[str, ...]
    unresolved_questions: tuple[str, ...]


class PlayDataSafetyCsvValidator:
    """Validates answer requirements across Google Play question groups."""

    def validate(self, answers: list[DataSafetyAnswer]) -> ValidationReport:
        errors: list[str] = []
        warnings: list[str] = []

        # Group answers by question_id
        groups: dict[str, list[DataSafetyAnswer]] = {}
        for ans in answers:
            groups.setdefault(ans.question_id, []).append(ans)

        unresolved: list[str] = []

        for q_id, group in groups.items():
            req = group[0].answer_requirement

            if req == AnswerRequirement.REQUIRED:
                # Must have a non-None answer
                non_blank = [a for a in group if a.response_value is not None]
                if not non_blank:
                    errors.append(f"Question '{q_id}' is REQUIRED but has blank response.")
                    unresolved.append(q_id)

            elif req == AnswerRequirement.SINGLE_CHOICE:
                true_choices = [a for a in group if a.response_value is True]
                if len(true_choices) > 1:
                    errors.append(f"Question '{q_id}' is SINGLE_CHOICE but has multiple TRUE selections: {[a.response_id for a in true_choices]}.")
                    unresolved.append(q_id)

            elif req == AnswerRequirement.MULTIPLE_CHOICE:
                # Typically at least one choice or valid explicit selection
                pass

            elif req == AnswerRequirement.OPTIONAL:
                # Blank is completely valid
                pass

        if errors:
            completeness = "PARTIAL" if len(errors) < len(groups) else "REJECTED"
            accepted = completeness != "REJECTED"
        else:
            completeness = "COMPLETE"
            accepted = True

        return ValidationReport(
            accepted=accepted,
            completeness=completeness,
            errors=tuple(errors),
            warnings=tuple(warnings),
            unresolved_questions=tuple(unresolved),
        )
