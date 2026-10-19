"""Artifact existence and size validation."""

import os
from reviewguard.domain.errors import NotFoundError, TooLargeError


def check_artifact_file(file_path: str, max_input_bytes: int) -> int:
    """Validate that the artifact path exists, is a readable regular file, and within size limit.

    Resolves top-level symlink once. Returns file size in bytes.
    Raises NotFoundError or TooLargeError.
    """
    if not os.path.exists(file_path):
        raise NotFoundError(f"Artifact not found: {file_path}")

    # Resolve top-level symlink once
    real_path = os.path.realpath(file_path) if os.path.islink(file_path) else file_path

    if not os.path.isfile(real_path):
        raise NotFoundError(f"Artifact is not a regular file: {file_path}")

    try:
        size = os.path.getsize(real_path)
    except OSError as e:
        raise NotFoundError(f"Cannot read artifact metadata: {e}")

    if size > max_input_bytes:
        raise TooLargeError(f"File size {size} exceeds max_input_bytes {max_input_bytes}")

    return size


check_file_and_get_size = check_artifact_file
