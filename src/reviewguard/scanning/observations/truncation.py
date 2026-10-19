"""UTF-8-safe deterministic value truncation."""

from typing import Any, Tuple


def truncate_value(val: Any, max_bytes: int = 4096) -> Tuple[Any, bool]:
    """Truncate string values to at most max_bytes on a valid UTF-8 boundary.

    Non-string values (int, bool, None) are returned unmodified.
    Returns (truncated_value, was_truncated).
    """
    if not isinstance(val, str):
        return val, False

    encoded = val.encode("utf-8")
    if len(encoded) <= max_bytes:
        return val, False

    # Truncate at max_bytes, then roll back if in the middle of a multi-byte sequence
    sliced = encoded[:max_bytes]
    while sliced:
        try:
            decoded = sliced.decode("utf-8")
            return decoded, True
        except UnicodeDecodeError:
            sliced = sliced[:-1]

    return "", True


truncate_observation_value = truncate_value
