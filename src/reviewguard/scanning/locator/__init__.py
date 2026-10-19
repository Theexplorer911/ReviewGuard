"""Locator grammar and validation."""

from reviewguard.scanning.locator.pattern import is_valid_locator, LOCATOR_REGEX
from reviewguard.scanning.locator.grammar import parse_locator, build_locator, ParsedLocator, PathSegment

__all__ = [
    "is_valid_locator",
    "LOCATOR_REGEX",
    "parse_locator",
    "build_locator",
    "ParsedLocator",
    "PathSegment",
]
