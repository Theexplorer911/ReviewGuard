"""Archive member path normalization."""

from reviewguard.domain.errors import UnsafeEntry


def normalize_member_name(raw: str) -> str:
    """Return a POSIX relative path or raise UnsafeEntry. Pure.

    - Rejects empty, null byte, backslash, leading slash, drive letters (e.g. C:).
    - Rejects any '..' component traversal.
    - Rejects control characters (< 0x20).
    - Preserves trailing slash semantics for directories if needed, or normalized parts.
    """
    if not raw or "\x00" in raw or "\\" in raw:
        raise UnsafeEntry("E_ZIP_SLIP", raw)
    if raw.startswith("/") or (len(raw) > 1 and raw[1] == ":"):
        raise UnsafeEntry("E_ZIP_SLIP", raw)

    parts = [p for p in raw.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise UnsafeEntry("E_ZIP_SLIP", raw)
    if any(ord(c) < 0x20 for p in parts for c in p):
        raise UnsafeEntry("E_ZIP_SLIP", raw)

    # Return normalized POSIX path
    norm = "/".join(parts)
    if raw.endswith("/") and norm:
        return norm + "/"
    return norm
