"""Evaluation comparators package."""

from reviewguard.evaluation.comparators.detection import calculate_metrics
from reviewguard.evaluation.comparators.matcher import align_findings

__all__ = [
    "align_findings",
    "calculate_metrics",
]
