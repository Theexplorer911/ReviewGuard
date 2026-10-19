"""Safe plist parsing with XXE pre-check, depth limits, and plistlib only."""

import plistlib
from typing import Any, Tuple
from reviewguard.domain.gaps import PARSE_ERROR, PLIST_TOO_DEEP, XXE_REJECTED


def _check_depth(obj: Any, current_depth: int, max_depth: int) -> bool:
    """Return False if structure depth exceeds max_depth."""
    if current_depth > max_depth:
        return False
    if isinstance(obj, dict):
        for v in obj.values():
            if not _check_depth(v, current_depth + 1, max_depth):
                return False
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            if not _check_depth(item, current_depth + 1, max_depth):
                return False
    return True


def parse_safe_plist(data: bytes, max_depth: int = 32) -> Tuple[Any, str | None]:
    """Safely parse plist data (XML or binary) using plistlib only.

    - Pre-checks for XXE vectors (<!DOCTYPE, <!ENTITY). Returns (None, 'xxe_rejected').
    - Enforces max_plist_depth. Returns (None, 'plist_too_deep').
    - On malformed plist, returns (None, 'parse_error').
    - On success, returns (parsed_dict_or_list, None).
    """
    if not data:
        return None, PARSE_ERROR

    # XXE pre-check on raw bytes or text
    header_sample = data[:4096].lower()
    if b"<!entity" in header_sample:
        return None, XXE_REJECTED
    if b"<!doctype" in header_sample and (b"[" in header_sample or b"system" in header_sample):
        return None, XXE_REJECTED

    try:
        parsed = plistlib.loads(data)
    except Exception:
        return None, PARSE_ERROR

    if not _check_depth(parsed, 1, max_depth):
        return None, PLIST_TOO_DEEP

    return parsed, None
