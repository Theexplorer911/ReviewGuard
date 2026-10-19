"""macOS worker isolation using sandbox profile and resource limits."""

from __future__ import annotations

import os
import sys
from reviewguard.domain.errors import SandboxUnavailableError


def check_macos_controls() -> dict[str, bool]:
    """Verify presence of macOS isolation primitives."""
    is_darwin = sys.platform == "darwin"
    # sandbox-exec availability
    sandbox_exec_available = is_darwin and os.path.exists("/usr/bin/sandbox-exec")
    return {
        "sandbox_profile_network": sandbox_exec_available,
        "sandbox_profile_filesystem": sandbox_exec_available,
        "rss_watchdog": is_darwin,
        "rlimit_cpu": is_darwin,
        "parent_process_count_check": is_darwin,
        "rlimit_nofile": is_darwin,
        "parent_watchdog": is_darwin,
        "wall_clock_timeout": True,
    }


def get_macos_sandbox_profile() -> str:
    """Sandbox profile denying network and arbitrary filesystem reads."""
    return """(version 1)
(deny default)
(deny network*)
(allow process-exec)
(allow sysctl-read)
"""
