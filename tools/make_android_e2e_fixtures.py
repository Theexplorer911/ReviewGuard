"""Deterministic fixture generator for ReviewGuard Android E2E tests.

Generates 100% synthetic APK test artifacts with valid and invalid AXML binary manifests:
1. minimal_valid.apk: Valid minimal APK with genuine binary AndroidManifest.xml.
2. complex_valid.apk: Valid APK with permissions, components, and queries.
3. missing_manifest.apk: Valid ZIP package lacking AndroidManifest.xml.
4. malformed_manifest.apk: Valid ZIP package containing unparseable AndroidManifest.xml.
5. corrupt_archive.apk: Truncated ZIP file failing archive-level intake.

No Android SDK, aapt, or external build tools required.
"""

from __future__ import annotations

import hashlib
import io
from pathlib import Path
import struct
import zipfile


# ── Binary AXML Generation Utilities ──────────────────────────────────────────

def build_string_pool(strings: list[str]) -> bytes:
    """Build a StringPool chunk (0x0001) for AXML using UTF-8 encoding."""
    header_size = 28
    string_count = len(strings)
    flags = 0x00000100  # UTF-8 flag

    encoded_strings = []
    offsets = []
    curr_offset = 0

    for s in strings:
        offsets.append(curr_offset)
        b = s.encode("utf-8")
        char_len = len(s)
        byte_len = len(b)

        # varint encoding for lengths
        s_data = bytearray()
        if char_len > 127:
            s_data.append((char_len >> 8) | 0x80)
            s_data.append(char_len & 0xFF)
        else:
            s_data.append(char_len)

        if byte_len > 127:
            s_data.append((byte_len >> 8) | 0x80)
            s_data.append(byte_len & 0xFF)
        else:
            s_data.append(byte_len)

        s_data.extend(b)
        s_data.append(0x00)  # null terminator
        encoded_strings.append(bytes(s_data))
        curr_offset += len(s_data)

    strings_bytes = b"".join(encoded_strings)
    # Pad strings_bytes to 4-byte boundary
    pad_len = (4 - (len(strings_bytes) % 4)) % 4
    strings_bytes += b"\x00" * pad_len

    offsets_bytes = b"".join(struct.pack("<I", off) for off in offsets)
    strings_start = header_size + len(offsets_bytes)
    chunk_size = strings_start + len(strings_bytes)

    header = struct.pack(
        "<HHIIIIII",
        0x0001,        # CHUNK_STRING_POOL
        header_size,   # 28
        chunk_size,
        string_count,
        0,             # style_count
        flags,         # UTF-8
        strings_start,
        0,             # styles_start
    )
    return header + offsets_bytes + strings_bytes


def build_resource_map(res_ids: list[int]) -> bytes:
    """Build a ResourceMap chunk (0x0180)."""
    header_size = 8
    chunk_size = header_size + len(res_ids) * 4
    header = struct.pack("<HHI", 0x0180, header_size, chunk_size)
    return header + b"".join(struct.pack("<I", rid) for rid in res_ids)


def build_start_element(name_idx: int, attributes: list[tuple[int, int, int, int, int]]) -> bytes:
    """Build a START_ELEMENT chunk (0x0102).

    attributes: list of (ns_idx, name_idx, raw_val_idx, typed_data_type, typed_data)
    """
    attr_start = 20
    attr_size = 20
    attr_count = len(attributes)
    chunk_size = 36 + attr_count * attr_size

    header = struct.pack("<HHI", 0x0102, 16, chunk_size)
    body = struct.pack(
        "<IIiIHHHHHH",
        1,             # line_number
        0xFFFFFFFF,    # comment_idx
        -1,            # ns_idx
        name_idx,
        attr_start,
        attr_size,
        attr_count,
        0,             # id_idx
        0,             # class_idx
        0,             # style_idx
    )
    attrs_bytes = bytearray()
    for ns_i, n_i, raw_i, dt_type, dt_data in attributes:
        attrs_bytes.extend(struct.pack("<iIiHBB I", ns_i, n_i, raw_i, 8, 0, dt_type, dt_data))

    return header + body + bytes(attrs_bytes)


def build_end_element(name_idx: int) -> bytes:
    """Build an END_ELEMENT chunk (0x0103)."""
    chunk_size = 24
    header = struct.pack("<HHI", 0x0103, 16, chunk_size)
    body = struct.pack(
        "<IIiI",
        1,             # line_number
        0xFFFFFFFF,    # comment_idx
        -1,            # ns_idx
        name_idx,
    )
    return header + body


def make_deterministic_zip(entries: dict[str, bytes]) -> bytes:
    """Create a byte-identical ZIP archive regardless of environment."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(entries.keys()):
            zinfo = zipfile.ZipInfo(filename=name, date_time=(2026, 1, 1, 0, 0, 0))
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.external_attr = 0o644 << 16
            zf.writestr(zinfo, entries[name])
    return buf.getvalue()


# ── Manifest Generators ────────────────────────────────────────────────────────

def make_minimal_axml_bytes() -> bytes:
    """Generate minimal valid Android binary XML manifest."""
    strings = [
        "manifest",          # 0
        "package",           # 1
        "com.reviewguard.e2e.sample",  # 2
        "versionCode",       # 3
        "versionName",       # 4
        "1.0.0",             # 5
        "uses-sdk",          # 6
        "minSdkVersion",     # 7
        "targetSdkVersion",  # 8
        "application",       # 9
        "allowBackup",       # 10
        "activity",          # 11
        "name",              # 12
        ".MainActivity",     # 13
        "exported",          # 14
    ]
    res_map = [
        0,           # 0: manifest
        0,           # 1: package
        0,           # 2: com.reviewguard.e2e.sample
        0x01010024,  # 3: versionCode
        0x01010025,  # 4: versionName
        0,           # 5: 1.0.0
        0,           # 6: uses-sdk
        0x0101020B,  # 7: minSdkVersion
        0x0101020C,  # 8: targetSdkVersion
        0,           # 9: application
        0x0101021B,  # 10: allowBackup
        0,           # 11: activity
        0x01010003,  # 12: name
        0,           # 13: .MainActivity
        0x0101000E,  # 14: exported
    ]

    sp_bytes = build_string_pool(strings)
    rm_bytes = build_resource_map(res_map)

    # <manifest package="com.reviewguard.e2e.sample" android:versionCode=100 android:versionName="1.0.0">
    manifest_start = build_start_element(0, [
        (-1, 1, 2, 0x03, 2),        # package="com.reviewguard.e2e.sample"
        (-1, 3, -1, 0x10, 100),     # android:versionCode=100
        (-1, 4, 5, 0x03, 5),        # android:versionName="1.0.0"
    ])

    # <uses-sdk android:minSdkVersion=24 android:targetSdkVersion=34 />
    sdk_start = build_start_element(6, [
        (-1, 7, -1, 0x10, 24),      # android:minSdkVersion=24
        (-1, 8, -1, 0x10, 34),      # android:targetSdkVersion=34
    ])
    sdk_end = build_end_element(6)

    # <application android:allowBackup=false>
    app_start = build_start_element(9, [
        (-1, 10, -1, 0x12, 0),      # android:allowBackup=false
    ])

    # <activity android:name=".MainActivity" android:exported=true />
    act_start = build_start_element(11, [
        (-1, 12, 13, 0x03, 13),     # android:name=".MainActivity"
        (-1, 14, -1, 0x12, 1),      # android:exported=true
    ])
    act_end = build_end_element(11)

    app_end = build_end_element(9)
    manifest_end = build_end_element(0)

    chunks = sp_bytes + rm_bytes + manifest_start + sdk_start + sdk_end + app_start + act_start + act_end + app_end + manifest_end
    doc_size = 8 + len(chunks)
    return struct.pack("<II", 0x00080003, doc_size) + chunks


def make_complex_axml_bytes() -> bytes:
    """Generate richer valid Android binary XML with permissions, queries, and components."""
    strings = [
        "manifest",                               # 0
        "package",                                # 1
        "com.reviewguard.e2e.complex",            # 2
        "versionCode",                            # 3
        "versionName",                            # 4
        "2.0.0",                                  # 5
        "uses-sdk",                               # 6
        "minSdkVersion",                          # 7
        "targetSdkVersion",                       # 8
        "uses-permission",                        # 9
        "name",                                   # 10
        "android.permission.INTERNET",            # 11
        "android.permission.ACCESS_NETWORK_STATE",# 12
        "application",                            # 13
        "allowBackup",                            # 14
        "debuggable",                             # 15
        "activity",                               # 16
        ".MainActivity",                          # 17
        "exported",                               # 18
        "service",                                # 19
        ".SyncService",                           # 20
        "queries",                                # 21
        "package_elem",                           # 22 ("package" tag inside queries)
        "com.google.android.apps.maps",           # 23
    ]
    res_map = [
        0,           # 0: manifest
        0,           # 1: package
        0,           # 2
        0x01010024,  # 3: versionCode
        0x01010025,  # 4: versionName
        0,           # 5
        0,           # 6: uses-sdk
        0x0101020B,  # 7: minSdkVersion
        0x0101020C,  # 8: targetSdkVersion
        0,           # 9: uses-permission
        0x01010003,  # 10: name
        0,           # 11
        0,           # 12
        0,           # 13: application
        0x0101021B,  # 14: allowBackup
        0x0101000D,  # 15: debuggable
        0,           # 16: activity
        0,           # 17
        0x0101000E,  # 18: exported
        0,           # 19: service
        0,           # 20
        0,           # 21: queries
        0,           # 22
        0,           # 23
    ]

    sp_bytes = build_string_pool(strings)
    rm_bytes = build_resource_map(res_map)

    manifest_start = build_start_element(0, [
        (-1, 1, 2, 0x03, 2),        # package="com.reviewguard.e2e.complex"
        (-1, 3, -1, 0x10, 200),     # android:versionCode=200
        (-1, 4, 5, 0x03, 5),        # android:versionName="2.0.0"
    ])

    sdk_start = build_start_element(6, [
        (-1, 7, -1, 0x10, 26),      # android:minSdkVersion=26
        (-1, 8, -1, 0x10, 34),      # android:targetSdkVersion=34
    ])
    sdk_end = build_end_element(6)

    # Permission 1: INTERNET
    perm1_start = build_start_element(9, [
        (-1, 10, 11, 0x03, 11),     # android:name="android.permission.INTERNET"
    ])
    perm1_end = build_end_element(9)

    # Permission 2: ACCESS_NETWORK_STATE
    perm2_start = build_start_element(9, [
        (-1, 10, 12, 0x03, 12),     # android:name="android.permission.ACCESS_NETWORK_STATE"
    ])
    perm2_end = build_end_element(9)

    # Queries: <queries><package android:name="com.google.android.apps.maps" /></queries>
    queries_start = build_start_element(21, [])
    # In manifest_queries.py, tag == "package"
    pkg_query_start = build_start_element(1, [
        (-1, 10, 23, 0x03, 23),     # android:name="com.google.android.apps.maps"
    ])
    pkg_query_end = build_end_element(1)
    queries_end = build_end_element(21)

    # Application with activity and service
    app_start = build_start_element(13, [
        (-1, 14, -1, 0x12, 1),      # android:allowBackup=true
        (-1, 15, -1, 0x12, 0),      # android:debuggable=false
    ])

    act_start = build_start_element(16, [
        (-1, 10, 17, 0x03, 17),     # android:name=".MainActivity"
        (-1, 18, -1, 0x12, 1),      # android:exported=true
    ])
    act_end = build_end_element(16)

    srv_start = build_start_element(19, [
        (-1, 10, 20, 0x03, 20),     # android:name=".SyncService"
        (-1, 18, -1, 0x12, 0),      # android:exported=false
    ])
    srv_end = build_end_element(19)

    app_end = build_end_element(13)
    manifest_end = build_end_element(0)

    chunks = (
        sp_bytes
        + rm_bytes
        + manifest_start
        + sdk_start
        + sdk_end
        + perm1_start
        + perm1_end
        + perm2_start
        + perm2_end
        + queries_start
        + pkg_query_start
        + pkg_query_end
        + queries_end
        + app_start
        + act_start
        + act_end
        + srv_start
        + srv_end
        + app_end
        + manifest_end
    )
    doc_size = 8 + len(chunks)
    return struct.pack("<II", 0x00080003, doc_size) + chunks


# ── Fixture Set Generation ────────────────────────────────────────────────────

def generate_android_e2e_fixtures(output_dirs: list[Path]) -> dict[str, str]:
    """Generate deterministic synthetic APK fixtures into target directories."""
    minimal_axml = make_minimal_axml_bytes()
    complex_axml = make_complex_axml_bytes()
    malformed_axml = b"NOT_AXML_MAGIC_CORRUPT_BYTES_0123456789ABCDEF"
    classes_dex = b"dex\n035\x00" + b"\x00" * 32

    # 1. minimal_valid.apk
    minimal_zip = make_deterministic_zip({
        "AndroidManifest.xml": minimal_axml,
        "classes.dex": classes_dex,
    })

    # 2. complex_valid.apk
    complex_zip = make_deterministic_zip({
        "AndroidManifest.xml": complex_axml,
        "classes.dex": classes_dex,
        "res/values/strings.xml": b"<resources/>",
    })

    # 3. missing_manifest.apk
    missing_manifest_zip = make_deterministic_zip({
        "classes.dex": classes_dex,
        "res/values/strings.xml": b"<resources/>",
    })

    # 4. malformed_manifest.apk
    malformed_zip = make_deterministic_zip({
        "AndroidManifest.xml": malformed_axml,
        "classes.dex": classes_dex,
    })

    # 5. corrupt_archive.apk (truncated ZIP)
    corrupt_zip = minimal_zip[:64]

    digests = {
        "minimal_valid.apk": hashlib.sha256(minimal_zip).hexdigest(),
        "complex_valid.apk": hashlib.sha256(complex_zip).hexdigest(),
        "missing_manifest.apk": hashlib.sha256(missing_manifest_zip).hexdigest(),
        "malformed_manifest.apk": hashlib.sha256(malformed_zip).hexdigest(),
        "corrupt_archive.apk": hashlib.sha256(corrupt_zip).hexdigest(),
    }

    provenance_text = f"""# Android E2E Fixture Provenance Register

These synthetic APK fixtures are 100% synthetically generated for ReviewGuard end-to-end and scanner tests.
No customer artifacts, proprietary binaries, or third-party code are used.

## Generated Fixtures

### 1. `minimal_valid.apk`
- **SHA-256**: `{digests['minimal_valid.apk']}`
- **Structure**:
  - `AndroidManifest.xml` (valid binary AXML: package `com.reviewguard.e2e.sample`, SDK 24-34, `MainActivity` exported)
  - `classes.dex`
- **Expected Behavior**: Valid Android package. All 5 extractors succeed, extracting package, versions, SDK targets, activity component, and deferred gaps (`apk_signature_unverified`, `dex_parsing_deferred`, etc.).

### 2. `complex_valid.apk`
- **SHA-256**: `{digests['complex_valid.apk']}`
- **Structure**:
  - `AndroidManifest.xml` (valid binary AXML: package `com.reviewguard.e2e.complex`, SDK 26-34, permissions `INTERNET` and `ACCESS_NETWORK_STATE`, queries, `MainActivity` exported, `SyncService` unexported)
  - `classes.dex`
  - `res/values/strings.xml`
- **Expected Behavior**: Valid Android package with permissions, queries, and multiple components. Extracts permission and component observations.

### 3. `missing_manifest.apk`
- **SHA-256**: `{digests['missing_manifest.apk']}`
- **Structure**:
  - `classes.dex`
  - `res/values/strings.xml`
- **Expected Behavior**: Readable ZIP archive lacking root `AndroidManifest.xml`. Scanner intake and view raise `NoManifestError` (code `E_NO_MANIFEST`, exit code 22).

### 4. `malformed_manifest.apk`
- **SHA-256**: `{digests['malformed_manifest.apk']}`
- **Structure**:
  - `AndroidManifest.xml` (corrupt bytes lacking valid AXML magic/header)
  - `classes.dex`
- **Expected Behavior**: Readable ZIP archive whose manifest cannot be parsed by `parse_axml`. Scanner raises `ManifestUnreadableError` (code `E_MANIFEST_UNREADABLE`, exit code 23).

### 5. `corrupt_archive.apk`
- **SHA-256**: `{digests['corrupt_archive.apk']}`
- **Structure**: Truncated ZIP data (first 64 bytes of ZIP archive).
- **Expected Behavior**: Archive intake fails with `CorruptArtifactError` (`CorruptError`, code `E_CORRUPT`, exit code 14).
"""

    for out_dir in output_dirs:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "minimal_valid.apk").write_bytes(minimal_zip)
        (out_dir / "complex_valid.apk").write_bytes(complex_zip)
        (out_dir / "missing_manifest.apk").write_bytes(missing_manifest_zip)
        (out_dir / "malformed_manifest.apk").write_bytes(malformed_zip)
        (out_dir / "corrupt_archive.apk").write_bytes(corrupt_zip)
        (out_dir / "PROVENANCE.md").write_text(provenance_text, encoding="utf-8")

    return digests


if __name__ == "__main__":
    dirs = [Path("tests/fixtures/apk/e2e"), Path("fixtures/apk/e2e")]
    hashes = generate_android_e2e_fixtures(dirs)
    print("Generated Android E2E fixtures:")
    for name, sha in hashes.items():
        print(f"  {name}: {sha}")
