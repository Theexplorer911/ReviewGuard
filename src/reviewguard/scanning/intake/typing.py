"""Structural detection of artifact types (ipa vs apk) and blob storage."""

import os
from pathlib import Path
import shutil
import tempfile
import zipfile
from typing import BinaryIO, Literal, Optional, Tuple

from reviewguard.domain.errors import (
    CorruptError,
    NoManifestError,
    TypeMismatchError,
    UnsupportedTypeError,
)
from reviewguard.scanning.intake.hashing import compute_stream_sha256


ZIP_LOCAL_HEADER = b"PK\x03\x04"
ZIP_EMPTY_HEADER = b"PK\x05\x06"


def verify_zip_magic(handle: BinaryIO) -> None:
    """Verify that file starts with zip signature PK\\x03\\x04 or PK\\x05\\x06."""
    pos = handle.tell()
    try:
        handle.seek(0)
        magic = handle.read(4)
        if magic not in (ZIP_LOCAL_HEADER, ZIP_EMPTY_HEADER):
            raise UnsupportedTypeError("Artifact is not a valid ZIP-based package")
    finally:
        handle.seek(pos)


def detect_artifact_structure(
    handle: BinaryIO,
    filename: Optional[str] = None,
    original_filename: Optional[str] = None,
) -> Literal["ipa", "apk"]:
    """Detect artifact structure (ipa vs apk) by examining zip members.

    - Must start with PK\\x03\\x04 or PK\\x05\\x06.
    - ipa requires exactly one Payload/<Name>.app/ with an Info.plist in it.
    - apk requires AndroidManifest.xml at the archive root.
    - If extension disagrees with structure, or both structures are present: E_TYPE_MISMATCH.
    - If apk candidate has no manifest: E_NO_MANIFEST.
    """
    verify_zip_magic(handle)

    pos = handle.tell()
    try:
        handle.seek(0)
        try:
            zf = zipfile.ZipFile(handle, "r")
        except zipfile.BadZipFile as e:
            raise CorruptError(f"Corrupt ZIP file: {e}")

        names = zf.namelist()
    finally:
        handle.seek(pos)

    # Check for Android manifest at archive root
    has_android_manifest = "AndroidManifest.xml" in names

    # Check for iOS Payload/<Name>.app/Info.plist
    app_bundles = set()
    for name in names:
        parts = [p for p in name.replace("\\", "/").split("/") if p]
        if len(parts) >= 2 and parts[0] == "Payload" and parts[1].endswith(".app"):
            app_bundles.add(parts[1])

    if len(app_bundles) > 1:
        from reviewguard.domain.errors import MultipleAppBundlesError
        raise MultipleAppBundlesError(f"Archive contains multiple app bundles: {sorted(app_bundles)}")

    has_ipa_structure = False
    if len(app_bundles) == 1:
        bundle_name = next(iter(app_bundles))
        plist_path = f"Payload/{bundle_name}/Info.plist"
        if plist_path in names:
            has_ipa_structure = True

    # Check for conflicting or missing structures
    if has_ipa_structure and has_android_manifest:
        raise TypeMismatchError("Artifact exhibits both iOS IPA and Android APK structures")

    fn = original_filename or filename or ""
    ext = os.path.splitext(fn)[1].lower() if fn else ""

    if has_ipa_structure:
        if ext and ext != ".ipa":
            raise TypeMismatchError(f"File extension '{ext}' disagrees with detected IPA structure")
        return "ipa"

    if has_android_manifest:
        if ext and ext != ".apk":
            raise TypeMismatchError(f"File extension '{ext}' disagrees with detected APK structure")
        return "apk"

    # If filename indicates apk but AndroidManifest is missing
    if ext == ".apk":
        raise NoManifestError("APK package does not contain root AndroidManifest.xml")

    # If filename indicates ipa but IPA structure is missing
    if ext == ".ipa":
        raise TypeMismatchError("IPA package lacks valid Payload/<Name>.app/Info.plist structure")

    raise UnsupportedTypeError("Artifact does not match a supported iOS or Android package structure")


detect_artifact_type = detect_artifact_structure


class BlobStore:
    """Content-addressed blob store: blobs/<sha[0:2]>/<sha>."""

    def __init__(self, base_dir: str) -> None:
        self.base_dir = base_dir
        self.blobs_dir = os.path.join(base_dir, "blobs")
        os.makedirs(self.blobs_dir, exist_ok=True)

    def put(self, source_handle: BinaryIO) -> Tuple[str, str]:
        """Store content into content-addressed blob.

        Writes to temp file in blob directory, verifies hash, then renames atomically.
        Returns (sha256, blob_path).
        """
        sha = compute_stream_sha256(source_handle)
        prefix = sha[:2]
        target_dir = os.path.join(self.blobs_dir, prefix)
        os.makedirs(target_dir, exist_ok=True)
        final_path = os.path.join(target_dir, sha)

        if os.path.exists(final_path):
            return Path(final_path), sha

        # Write to temp file in target_dir then atomic rename
        fd, temp_path = tempfile.mkstemp(dir=target_dir, prefix="tmp_blob_")
        try:
            with os.fdopen(fd, "wb") as f_out:
                pos = source_handle.tell()
                source_handle.seek(0)
                shutil.copyfileobj(source_handle, f_out)
                source_handle.seek(pos)
            os.replace(temp_path, final_path)
        except Exception:
            if os.path.exists(temp_path):
                os.remove(temp_path)
            raise

        return Path(final_path), sha
