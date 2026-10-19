"""Streaming SHA-256 hashing."""

import hashlib
from typing import BinaryIO


def compute_stream_sha256(handle: BinaryIO, chunk_size: int = 1024 * 1024) -> str:
    """Compute SHA-256 in streaming chunks (default 1 MB)."""
    hasher = hashlib.sha256()
    pos = handle.tell()
    try:
        handle.seek(0)
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
        return hasher.hexdigest()
    finally:
        handle.seek(pos)


hash_stream_sha256 = compute_stream_sha256
