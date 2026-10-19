"""Parent worker process runner.

Launches worker child, enforces isolation controls, pipes handle, monitors timeout,
bounds memory and stdout, and deserializes ScanResult.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from typing import BinaryIO, Tuple

from reviewguard.domain.errors import (
    ExtractorCrashError,
    ExtractorOomError,
    OutputTooLargeError,
    SandboxUnavailableError,
    TimeoutError,
    FatalScanError,
)
from reviewguard.domain.models import ExecutionMetadata, ScanOptions, ScanResult
from reviewguard.scanning.worker.controls import ControlSet
from reviewguard.scanning.worker.protocol import (
    deserialize_worker_response,
    map_exit_code_to_error,
    serialize_worker_request,
)


def run_isolated_scan(
    blob_file: BinaryIO,
    artifact_sha256: str,
    artifact_kind: str,
    options: ScanOptions,
) -> tuple[ScanResult, ExecutionMetadata]:
    """Launch sandboxed child worker to scan blob.

    Returns (ScanResult, ExecutionMetadata).
    Raises FatalScanError on any violation or failure.
    """
    control_set = ControlSet()
    start_time = time.monotonic()
    controls_verified: list[str] = []

    win_mgr = None
    target_handle: int = -1

    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes
        import msvcrt
        from reviewguard.scanning.worker.windows import WindowsIsolationManager

        win_mgr = WindowsIsolationManager(memory_limit_bytes=options.limits.worker_memory_bytes)
        try:
            win_mgr.setup_job_object()
        except Exception as e:
            raise SandboxUnavailableError(f"job_object_memory_limit: {e}")

        raw_fd = blob_file.fileno()
        os_handle = msvcrt.get_osfhandle(raw_fd)
        target_handle = int(os_handle)

        # Make the handle inheritable
        HANDLE_FLAG_INHERIT = 1
        kernel32 = ctypes.windll.kernel32
        if not kernel32.SetHandleInformation(
            wintypes.HANDLE(target_handle),
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        ):
            win_mgr.close()
            raise SandboxUnavailableError("handle_list_inheritance: Failed to set handle inherit flag")

        active_status = win_mgr.setup_appcontainer_and_handles(target_handle)
        control_set.verify_all(active_status)
        controls_verified = sorted(active_status.keys())

    elif sys.platform.startswith("linux"):
        from reviewguard.scanning.worker.linux import check_linux_controls
        active_status = check_linux_controls()
        control_set.verify_all(active_status)
        controls_verified = sorted(active_status.keys())
        target_handle = blob_file.fileno()

    elif sys.platform == "darwin":
        from reviewguard.scanning.worker.macos import check_macos_controls
        active_status = check_macos_controls()
        control_set.verify_all(active_status)
        controls_verified = sorted(active_status.keys())
        target_handle = blob_file.fileno()

    else:
        raise SandboxUnavailableError(f"Unsupported operating system: {sys.platform}")

    req_bytes = serialize_worker_request(
        handle=target_handle,
        artifact_sha256=artifact_sha256,
        artifact_kind=artifact_kind,
        options=options,
    )

    env = dict(os.environ)
    env["PYTHONHASHSEED"] = "0"

    cmd = [sys.executable, "-m", "reviewguard.scanning.worker.child"]

    pass_fds = ()
    close_fds = False if sys.platform == "win32" else True
    if sys.platform != "win32":
        pass_fds = (target_handle,)
        close_fds = True

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=pass_fds,
            close_fds=close_fds,
            env=env,
        )

        if sys.platform == "win32" and win_mgr:
            import ctypes
            from ctypes import wintypes
            # Assign process to Job Object
            proc_handle = wintypes.HANDLE(proc._handle)  # type: ignore[attr-defined]
            win_mgr.assign_process(proc_handle)

        stdout_data, stderr_data = b"", b""
        try:
            stdout_data, stderr_data = proc.communicate(
                input=req_bytes,
                timeout=options.limits.wall_clock_seconds,
            )
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise TimeoutError(f"Scan exceeded wall clock timeout of {options.limits.wall_clock_seconds}s")

        if len(stdout_data) > options.limits.max_stdout_bytes:
            proc.kill()
            raise OutputTooLargeError(
                f"Worker stdout exceeded limit ({len(stdout_data)} > {options.limits.max_stdout_bytes})"
            )

        if proc.returncode != 0:
            # Check for memory limit termination
            if proc.returncode in (-9, 137, 25):
                raise ExtractorOomError("Worker killed due to memory limit")
            raise map_exit_code_to_error(proc.returncode, stderr_data.decode("utf-8", errors="replace"))

        result = deserialize_worker_response(stdout_data)
        duration_ms = (time.monotonic() - start_time) * 1000.0

        metadata = ExecutionMetadata(
            isolation_level="sandbox",
            os_name=sys.platform,
            duration_ms=duration_ms,
            controls_verified=tuple(controls_verified),
        )
        return result, metadata

    finally:
        if win_mgr:
            win_mgr.close()
