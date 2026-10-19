"""Public scanner entry point.

Implements pure byte scan: scan(handle, options) -> ScanResult
"""

from __future__ import annotations

import io
from pathlib import Path
from typing import BinaryIO

from reviewguard.domain.errors import (
    CorruptArtifactError,
    FatalScanError,
    NotFoundError,
    TooLargeError,
    TypeMismatchError,
    UnsupportedTypeError,
)
from reviewguard.domain.models import ScanOptions, ScanResult
from reviewguard.scanning.intake.hashing import hash_stream_sha256
from reviewguard.scanning.intake.size import check_file_and_get_size
from reviewguard.scanning.intake.typing import detect_artifact_type
from reviewguard.scanning.worker.parent import run_isolated_scan


def scan(
    handle: BinaryIO | Path | str,
    options: ScanOptions,
    original_filename: str | None = None,
) -> ScanResult:
    """Scan an artifact handle or file path and return deterministic ScanResult.

    scanning/ is isolated and depends only on domain/.
    """
    file_to_close: BinaryIO | None = None

    try:
        if isinstance(handle, (str, Path)):
            p = Path(handle)
            original_filename = original_filename or p.name
            size = check_file_and_get_size(p, options.limits.max_input_bytes)
            f = open(p, "rb")
            file_to_close = f
            stream = f
        else:
            stream = handle
            # Verify stream size if seekable
            if stream.seekable():
                stream.seek(0, io.SEEK_END)
                size = stream.tell()
                stream.seek(0)
                if size > options.limits.max_input_bytes:
                    raise TooLargeError(f"Input size {size} exceeds max {options.limits.max_input_bytes}")

        # Compute SHA-256
        if stream.seekable():
            stream.seek(0)
        sha256_hash = hash_stream_sha256(stream)

        # Detect structural type
        if stream.seekable():
            stream.seek(0)
        detected_kind = detect_artifact_type(stream, original_filename=original_filename)

        # Platform check
        expected_kind = "ipa" if options.platform == "ios" else "apk"
        if detected_kind != expected_kind:
            raise TypeMismatchError(
                f"Artifact structural kind '{detected_kind}' does not match requested platform '{options.platform}'"
            )

        # Rewind before handing off to worker
        if stream.seekable():
            stream.seek(0)

        result, _ = run_isolated_scan(
            blob_file=stream,
            artifact_sha256=sha256_hash,
            artifact_kind=detected_kind,
            options=options,
        )
        return result

    finally:
        if file_to_close:
            file_to_close.close()
