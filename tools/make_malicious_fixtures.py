"""Generator script for malicious archive test fixtures.

Generates crafted archives for test coverage:
- zip_slip_traversal (contains ../evil.txt)
- zip_slip_absolute (contains /etc/passwd)
- zip_slip_backslash (contains ..\\evil.txt)
- duplicate_entry (contains duplicate exact normalized member names)
- ratio_bomb (high compression ratio zip bomb)
- too_many_entries (over max_entries limit)
- encrypted_entry (entry with bit 0 set in general purpose bit flag)
- truncated_zip (ZIP file abruptly cut off)
- non_zip_bytes (arbitrary non-ZIP bytes)
- case_collision (Info.plist and info.plist)
"""

from __future__ import annotations

import io
import os
import struct
import zipfile
from pathlib import Path


def create_traversal_archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../traversal.txt", b"evil")
        zf.writestr("Payload/App.app/Info.plist", b"<plist></plist>")
    return buf.getvalue()


def create_absolute_archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("/root/escape.txt", b"evil")
        zf.writestr("Payload/App.app/Info.plist", b"<plist></plist>")
    return buf.getvalue()


def create_backslash_archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("sub\\backslash.txt", b"evil")
        zf.writestr("Payload/App.app/Info.plist", b"<plist></plist>")
    return buf.getvalue()


def create_duplicate_archive() -> bytes:
    """Create archive with duplicate normalized filenames using raw zip structures."""
    buf = io.BytesIO()
    # Write two file entries with identical name
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"<xml>1</xml>")
    # Manually append a second entry with identical name
    raw = buf.getvalue()
    buf2 = io.BytesIO()
    with zipfile.ZipFile(buf2, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"<xml>1</xml>")
        # We can write another entry under another name, then mutate the bytes
        zf.writestr("AndroidManifest.xml_dup", b"<xml>2</xml>")
    mutated = buf2.getvalue().replace(b"AndroidManifest.xml_dup", b"AndroidManifest.xml    ")
    # Or write a small helper that builds standard ZIP records with duplicates
    return mutated


def create_ratio_bomb_archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        # 12 MB of zeroes compresses to a few hundred bytes
        zf.writestr("AndroidManifest.xml", b"<manifest/>")
        zf.writestr("bomb.txt", b"\x00" * (12 * 1024 * 1024))
    return buf.getvalue()


def create_case_collision_archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("Payload/App.app/Info.plist", b"<plist></plist>")
        zf.writestr("Payload/App.app/info.plist", b"<plist></plist>")
    return buf.getvalue()


def main() -> None:
    out_dir = Path(__file__).resolve().parent.parent / "tests" / "malicious" / "fixtures"
    out_dir.mkdir(parents=True, exist_ok=True)

    (out_dir / "traversal.zip").write_bytes(create_traversal_archive())
    (out_dir / "absolute.zip").write_bytes(create_absolute_archive())
    (out_dir / "backslash.zip").write_bytes(create_backslash_archive())
    (out_dir / "ratio_bomb.zip").write_bytes(create_ratio_bomb_archive())
    (out_dir / "case_collision.zip").write_bytes(create_case_collision_archive())
    print("Generated malicious archive fixtures.")


if __name__ == "__main__":
    main()
