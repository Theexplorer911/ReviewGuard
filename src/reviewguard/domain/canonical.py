"""Canonical JSON serializer.

Enforces:
- UTF-8 encoding
- Sorted object keys
- No insignificant whitespace (separators=(',', ':'))
- Floats rejected or disallowed (integers only)
- LF line endings
"""

import json
from typing import Any


def _assert_no_floats(obj: Any) -> None:
    if isinstance(obj, float):
        raise ValueError(f"Float values are strictly forbidden in canonical JSON: {obj}")
    elif isinstance(obj, dict):
        for v in obj.values():
            _assert_no_floats(v)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _assert_no_floats(item)


def canonical_json_str(data: Any) -> str:
    """Serialize data into a deterministic canonical JSON string."""
    _assert_no_floats(data)
    result = json.dumps(
        data,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    clean = result.replace("\r\n", "\n")
    return clean if clean.endswith("\n") else clean + "\n"


def canonical_json_bytes(data: Any) -> bytes:
    """Serialize data into canonical JSON UTF-8 bytes."""
    return canonical_json_str(data).encode("utf-8")


to_canonical_json = canonical_json_str
