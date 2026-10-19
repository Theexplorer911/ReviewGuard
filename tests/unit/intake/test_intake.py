"""Unit tests for intake hashing, typing, and blob store."""

import io
import plistlib
import zipfile
import pytest
from reviewguard.domain.errors import (
    CorruptArtifactError,
    MultipleAppBundlesError,
    NoAppBundleError,
    NoManifestError,
    NotFoundError,
    TooLargeError,
    TypeMismatchError,
    UnsupportedTypeError,
)
from reviewguard.scanning.intake.hashing import hash_stream_sha256
from reviewguard.scanning.intake.typing import BlobStore, detect_artifact_type


def test_hashing_sha256_empty():
    stream = io.BytesIO(b"")
    h = hash_stream_sha256(stream)
    assert h == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_hashing_sha256_known_string():
    stream = io.BytesIO(b"hello reviewguard")
    h = hash_stream_sha256(stream)
    # echo -n "hello reviewguard" | sha256sum
    import hashlib
    assert h == hashlib.sha256(b"hello reviewguard").hexdigest()


def test_detect_type_non_zip():
    stream = io.BytesIO(b"this is not a zip file at all")
    with pytest.raises(UnsupportedTypeError):
        detect_artifact_type(stream)


def test_detect_type_valid_apk():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest/>")
        zf.writestr("classes.dex", b"dex")
    buf.seek(0)
    kind = detect_artifact_type(buf, original_filename="app.apk")
    assert kind == "apk"


def test_detect_type_valid_ipa():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("Payload/MyApp.app/Info.plist", b"<plist/>")
    buf.seek(0)
    kind = detect_artifact_type(buf, original_filename="app.ipa")
    assert kind == "ipa"


def test_detect_type_extension_mismatch():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest/>")
    buf.seek(0)
    with pytest.raises(TypeMismatchError):
        detect_artifact_type(buf, original_filename="app.ipa")


def test_detect_type_ipa_multiple_bundles():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("Payload/App1.app/Info.plist", b"<plist/>")
        zf.writestr("Payload/App2.app/Info.plist", b"<plist/>")
    buf.seek(0)
    with pytest.raises(MultipleAppBundlesError):
        detect_artifact_type(buf)


def test_detect_type_apk_no_manifest():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("classes.dex", b"dex")
    buf.seek(0)
    with pytest.raises(NoManifestError):
        detect_artifact_type(buf, original_filename="app.apk")


def test_blob_store(tmp_path):
    store = BlobStore(tmp_path)
    data = b"sample blob bytes for storage"
    import hashlib
    expected_sha = hashlib.sha256(data).hexdigest()

    path, sha = store.put(io.BytesIO(data))
    assert sha == expected_sha
    assert path.is_file()
    assert path.read_bytes() == data

    # Verify deduplication / reuse
    path2, sha2 = store.put(io.BytesIO(data))
    assert path2 == path
    assert sha2 == sha


def test_check_artifact_file_not_found(tmp_path):
    from reviewguard.scanning.intake.size import check_artifact_file
    with pytest.raises(NotFoundError):
        check_artifact_file(str(tmp_path / "nonexistent.ipa"), 1000)


def test_check_artifact_file_is_directory(tmp_path):
    from reviewguard.scanning.intake.size import check_artifact_file
    with pytest.raises(NotFoundError):
        check_artifact_file(str(tmp_path), 1000)


def test_check_artifact_file_too_large(tmp_path):
    from reviewguard.scanning.intake.size import check_artifact_file
    f = tmp_path / "big.ipa"
    f.write_bytes(b"A" * 50)
    with pytest.raises(TooLargeError):
        check_artifact_file(str(f), max_input_bytes=10)


def test_check_artifact_file_valid(tmp_path):
    from reviewguard.scanning.intake.size import check_artifact_file
    f = tmp_path / "valid.ipa"
    f.write_bytes(b"12345")
    size = check_artifact_file(str(f), max_input_bytes=100)
    assert size == 5

    # Test symlink resolution if OS supports symlinks
    try:
        sym = tmp_path / "symlink.ipa"
        sym.symlink_to(f)
        assert check_artifact_file(str(sym), max_input_bytes=100) == 5
    except (OSError, NotImplementedError):
        pass
