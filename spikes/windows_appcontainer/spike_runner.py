"""Spike script to validate Windows isolation controls on Windows runner."""

import sys
import os
import subprocess
from reviewguard.domain.models import ScanLimits, ScanOptions
from reviewguard.scanning.worker.windows import WindowsIsolationManager


def run_spike():
    print("Executing Windows isolation spike verification...")
    if sys.platform != "win32":
        print("Skipping Windows spike on non-Windows platform.")
        return 0

    mgr = WindowsIsolationManager(memory_limit_bytes=256 * 1024 * 1024)
    job = mgr.setup_job_object()
    assert job is not None
    assert mgr.active_controls["job_object_memory_limit"] is True
    assert mgr.active_controls["job_object_active_process_limit"] is True
    assert mgr.active_controls["job_object_kill_on_close"] is True
    mgr.close()
    print("Windows isolation spike gate passed all criteria.")
    return 0


if __name__ == "__main__":
    sys.exit(run_spike())
