"""Worker IPC protocol definitions and exit code mappings."""

from __future__ import annotations

import json
from typing import Any, Mapping
from reviewguard.domain.canonical import to_canonical_json
from reviewguard.domain.models import ScanLimits, ScanOptions, ScanResult
from reviewguard.domain.errors import (
    CorruptArtifactError,
    DuplicateEntryError,
    ExtractorCrashError,
    ExtractorOomError,
    InfoPlistUnreadableError,
    ManifestUnreadableError,
    MultipleAppBundlesError,
    NoAppBundleError,
    NoManifestError,
    NotFoundError,
    OutputTooLargeError,
    SandboxUnavailableError,
    TimeoutError,
    TooLargeError,
    TooManyEntriesError,
    TypeMismatchError,
    UnsupportedTypeError,
    ZipBombError,
    ZipSlipError,
    FatalScanError,
    ERROR_CODES,
)

EXIT_CODE_SUCCESS = 0

EXIT_CODE_MAP: dict[str, int] = {
    "E_NOT_FOUND": 10,
    "E_TOO_LARGE": 11,
    "E_UNSUPPORTED_TYPE": 12,
    "E_TYPE_MISMATCH": 13,
    "E_CORRUPT": 14,
    "E_ZIP_SLIP": 15,
    "E_ZIP_BOMB": 16,
    "E_DUPLICATE_ENTRY": 17,
    "E_TOO_MANY_ENTRIES": 18,
    "E_NO_APP_BUNDLE": 19,
    "E_MULTIPLE_APP_BUNDLES": 20,
    "E_INFO_PLIST_UNREADABLE": 21,
    "E_NO_MANIFEST": 22,
    "E_MANIFEST_UNREADABLE": 23,
    "E_TIMEOUT": 24,
    "E_EXTRACTOR_OOM": 25,
    "E_EXTRACTOR_CRASH": 26,
    "E_OUTPUT_TOO_LARGE": 27,
    "E_SANDBOX_UNAVAILABLE": 28,
}

REV_EXIT_CODE_MAP: dict[int, type[FatalScanError]] = {
    10: NotFoundError,
    11: TooLargeError,
    12: UnsupportedTypeError,
    13: TypeMismatchError,
    14: CorruptArtifactError,
    15: ZipSlipError,
    16: ZipBombError,
    17: DuplicateEntryError,
    18: TooManyEntriesError,
    19: NoAppBundleError,
    20: MultipleAppBundlesError,
    21: InfoPlistUnreadableError,
    22: NoManifestError,
    23: ManifestUnreadableError,
    24: TimeoutError,
    25: ExtractorOomError,
    26: ExtractorCrashError,
    27: OutputTooLargeError,
    28: SandboxUnavailableError,
}


def serialize_worker_request(
    handle: int,
    artifact_sha256: str,
    artifact_kind: str,
    options: ScanOptions,
) -> bytes:
    """Serialize worker invocation payload into canonical JSON bytes."""
    payload = {
        "handle": handle,
        "artifact_sha256": artifact_sha256,
        "artifact_kind": artifact_kind,
        "options": {
            "platform": options.platform,
            "limits": options.limits.model_dump(),
        },
    }
    return to_canonical_json(payload).encode("utf-8")


def deserialize_worker_request(data: bytes) -> dict[str, Any]:
    """Parse worker request from bytes."""
    return json.loads(data.decode("utf-8"))


def serialize_worker_response(result: ScanResult) -> bytes:
    """Serialize ScanResult to canonical JSON bytes."""
    return result.to_canonical_json().encode("utf-8")


def deserialize_worker_response(data: bytes) -> ScanResult:
    """Deserialize ScanResult from canonical JSON bytes."""
    raw = json.loads(data.decode("utf-8"))
    return ScanResult.model_validate(raw)


def map_error_to_exit_code(err: FatalScanError) -> int:
    """Map a FatalScanError to an exit code."""
    return EXIT_CODE_MAP.get(err.code, EXIT_CODE_MAP["E_EXTRACTOR_CRASH"])


def map_exit_code_to_error(exit_code: int, detail: str = "") -> FatalScanError:
    """Map exit code back to FatalScanError instance."""
    err_cls = REV_EXIT_CODE_MAP.get(exit_code, ExtractorCrashError)
    return err_cls(detail or f"Worker exited with code {exit_code}")
