"""Findings Engine error hierarchy.

All exceptions carry a stable error code and human-readable detail.
"""

from __future__ import annotations


class FindingsEngineError(Exception):
    """Base class for all errors raised by the Findings Engine."""

    def __init__(
        self,
        code: str,
        detail: str = "",
        rule_id: str | None = None,
        observation_id: str | None = None,
    ) -> None:
        self.code = code
        self.detail = detail
        self.rule_id = rule_id
        self.observation_id = observation_id
        msg = f"[{code}]"
        if rule_id:
            msg += f" rule={rule_id}"
        if observation_id:
            msg += f" obs={observation_id}"
        if detail:
            msg += f" {detail}"
        super().__init__(msg)


class ObservationResolutionError(FindingsEngineError):
    """An observation referenced in rule evaluation results could not be found."""

    def __init__(self, observation_id: str, detail: str = "") -> None:
        super().__init__(
            code="E_FINDING_OBS_NOT_FOUND",
            detail=detail or f"Observation ID '{observation_id}' not found in scan observations.",
            observation_id=observation_id,
        )


class FindingSynthesisError(FindingsEngineError):
    """Failed to synthesize a finding from an evaluated rule."""

    def __init__(self, rule_id: str, detail: str = "") -> None:
        super().__init__(
            code="E_FINDING_SYNTHESIS_FAILED",
            detail=detail,
            rule_id=rule_id,
        )


class InvalidFindingDataError(FindingsEngineError):
    """Finding construction inputs or schema values were invalid."""

    def __init__(self, detail: str = "") -> None:
        super().__init__(
            code="E_FINDING_INVALID_DATA",
            detail=detail,
        )
