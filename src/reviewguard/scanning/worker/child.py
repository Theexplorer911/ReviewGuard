"""Worker child process entry point.

Runs inside the OS isolation boundary, reads canonical JSON request from stdin,
streams archive content from inherited handle, runs platform extractors,
and writes canonical JSON ScanResult to stdout.
"""

from __future__ import annotations

import io
import os
import sys
import tempfile
from typing import Any

from reviewguard.domain.errors import (
    ExtractorCrashError,
    ExtractorFailedError,
    FatalScanError,
)
from reviewguard.domain.gaps import REASON_EXTRACTOR_FAILED
from reviewguard.domain.models import (
    CoverageGap,
    Diagnostic,
    Observation,
    ScanLimits,
    ScanOptions,
    ScanResult,
)
from reviewguard.version import scanner_version
from reviewguard.scanning.archive.reader import SafeArchiveReader
from reviewguard.scanning.extractors.base import ExtractContext
from reviewguard.scanning.extractors.registry import get_extractors_for_platform
from reviewguard.scanning.views.apk import ApkView
from reviewguard.scanning.views.ipa import AppBundleView
from reviewguard.scanning.worker.protocol import (
    deserialize_worker_request,
    map_error_to_exit_code,
    serialize_worker_response,
)


def _open_handle(handle: int) -> io.RawIOBase:
    """Convert OS handle or file descriptor to a readable binary stream."""
    if sys.platform == "win32":
        import msvcrt
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
            return io.FileIO(fd, mode="rb", closefd=False)
        except OSError:
            # Handle might already be an open CRT descriptor
            return io.FileIO(handle, mode="rb", closefd=False)
    else:
        return io.FileIO(handle, mode="rb", closefd=False)


def run_worker_child() -> None:
    """Child main function."""
    temp_dir = tempfile.mkdtemp(prefix="reviewguard_worker_")
    try:
        raw_req = sys.stdin.buffer.read()
        if not raw_req:
            sys.exit(map_error_to_exit_code(ExtractorCrashError("Empty request")))

        req = deserialize_worker_request(raw_req)
        handle = req["handle"]
        artifact_sha256 = req["artifact_sha256"]
        artifact_kind = req["artifact_kind"]
        options = ScanOptions.model_validate(req["options"])

        stream = _open_handle(handle)
        reader = SafeArchiveReader(stream, limits=options.limits)

        # Build view
        if artifact_kind == "ipa":
            view = AppBundleView(reader, limits=options.limits)
        elif artifact_kind == "apk":
            view = ApkView(reader, limits=options.limits)
        else:
            raise ExtractorCrashError(f"Unknown artifact kind: {artifact_kind}")

        ctx = ExtractContext(
            artifact_sha256=artifact_sha256,
            artifact_kind=artifact_kind,
            limits=options.limits,
            archive_view=view,
        )

        all_observations: list[Observation] = []
        all_coverage_gaps: list[CoverageGap] = []
        all_diagnostics: list[Diagnostic] = []

        # Add index diagnostics (e.g. case collisions, symlinks)
        all_diagnostics.extend(reader.index.diagnostics)

        extractors = get_extractors_for_platform(options.platform)
        for ext in extractors:
            try:
                out = ext.run(view, ctx)
                all_observations.extend(out.observations)
                all_coverage_gaps.extend(out.coverage_gaps)
                all_diagnostics.extend(out.diagnostics)
            except FatalScanError:
                raise
            except Exception:
                # Section 8.1: unexpected extractor exception produces gap extractor_failed
                all_coverage_gaps.append(
                    CoverageGap(
                        locator=f"{ext.name}",
                        reason=REASON_EXTRACTOR_FAILED,
                    )
                )

        # Deterministic sorting
        sorted_observations = tuple(
            sorted(
                all_observations,
                key=lambda o: (o.source_path, o.kind, o.locator, o.id),
            )
        )
        sorted_coverage_gaps = tuple(
            sorted(
                all_coverage_gaps,
                key=lambda g: (g.locator, g.reason),
            )
        )
        sorted_diagnostics = tuple(
            sorted(
                all_diagnostics,
                key=lambda d: (d.code, d.locator or ""),
            )
        )

        result = ScanResult(
            artifact_sha256=artifact_sha256,
            artifact_kind=artifact_kind,
            scanner_version=scanner_version,
            observations=sorted_observations,
            coverage_gaps=sorted_coverage_gaps,
            diagnostics=sorted_diagnostics,
        )

        resp_bytes = serialize_worker_response(result)
        sys.stdout.buffer.write(resp_bytes)
        sys.stdout.buffer.flush()
        sys.exit(0)

    except FatalScanError as err:
        sys.exit(map_error_to_exit_code(err))
    except Exception as err:
        sys.exit(map_error_to_exit_code(ExtractorCrashError(str(err))))
    finally:
        import shutil
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    run_worker_child()
