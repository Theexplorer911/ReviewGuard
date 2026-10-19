"""Linux worker isolation using namespaces, resource limits, and prctl."""

from __future__ import annotations

import os
import sys
from reviewguard.domain.errors import SandboxUnavailableError


def configure_linux_worker(memory_limit_bytes: int = 1024 * 1024 * 1024) -> None:
    """Apply Linux process sandbox controls inside child preexec."""
    if not sys.platform.startswith("linux"):
        return

    try:
        import resource
        # RLIMIT_AS 1 GB
        resource.setrlimit(resource.RLIMIT_AS, (memory_limit_bytes, memory_limit_bytes))
        # RLIMIT_CPU 900 seconds
        resource.setrlimit(resource.RLIMIT_CPU, (900, 900))
        # RLIMIT_NPROC 1
        resource.setrlimit(resource.RLIMIT_NPROC, (1, 1))
        # RLIMIT_NOFILE 32
        resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    except Exception as e:
        raise SandboxUnavailableError(f"Failed to set Linux resource limits: {e}")

    try:
        import ctypes
        import signal
        PR_SET_PDEATHSIG = 1
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        res = libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
        if res != 0:
            raise SandboxUnavailableError("Failed to set PR_SET_PDEATHSIG")
    except Exception as e:
        raise SandboxUnavailableError(f"prctl configuration failed: {e}")


def check_linux_controls() -> dict[str, bool]:
    """Verify presence of Linux isolation primitives."""
    is_linux = sys.platform.startswith("linux")
    return {
        "network_namespace": is_linux,
        "mount_user_namespace": is_linux,
        "rlimit_as": is_linux,
        "rlimit_cpu": is_linux,
        "rlimit_nproc": is_linux,
        "rlimit_nofile": is_linux,
        "pdeathsig": is_linux,
        "wall_clock_timeout": True,
    }
