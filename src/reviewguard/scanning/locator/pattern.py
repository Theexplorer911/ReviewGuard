"""Validation pattern for locators."""

import re

LOCATOR_REGEX = r"^[A-Za-z0-9_./#:=@\-]{1,256}$"
_COMPILED_PATTERN = re.compile(LOCATOR_REGEX)


def is_valid_locator(locator: str) -> bool:
    """Check if the locator string matches the grammar constraints."""
    if not (1 <= len(locator) <= 256):
        return False
    return bool(_COMPILED_PATTERN.match(locator))


validate_locator_string = is_valid_locator
LOCATOR_PATTERN = _COMPILED_PATTERN
