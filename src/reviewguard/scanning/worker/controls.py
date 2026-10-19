"""ControlSet and isolation control verification.

Every control listed for an OS must be confirmed active before the worker starts.
If any fails, the scan raises E_SANDBOX_UNAVAILABLE with the control name.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from typing import Callable
from reviewguard.domain.errors import SandboxUnavailableError

# Environment variable to simulate disabled controls for test harnesses
ENV_DISABLE_CONTROLS = "REVIEWGUARD_DISABLE_CONTROLS"


@dataclass(frozen=True)
class Control:
    name: str
    description: str
    check_fn: Callable[[], bool]


class ControlSet:
    """Manages verification of all required platform isolation controls."""

    def __init__(self, platform_name: str | None = None) -> None:
        self.platform_name = platform_name or sys.platform
        self._disabled_controls: set[str] = set()
        env_disabled = os.environ.get(ENV_DISABLE_CONTROLS)
        if env_disabled:
            for item in env_disabled.split(","):
                if item.strip():
                    self._disabled_controls.add(item.strip())

    def disable_control_for_testing(self, name: str) -> None:
        """Testing hook to verify fail-closed behavior."""
        self._disabled_controls.add(name)

    def enable_control_for_testing(self, name: str) -> None:
        """Testing hook to re-enable control."""
        self._disabled_controls.discard(name)

    def get_required_controls(self) -> list[str]:
        """Return names of all required controls for the host platform."""
        if self.platform_name.startswith("linux"):
            return [
                "network_namespace",
                "mount_user_namespace",
                "rlimit_as",
                "rlimit_cpu",
                "rlimit_nproc",
                "rlimit_nofile",
                "pdeathsig",
                "wall_clock_timeout",
            ]
        elif self.platform_name == "darwin":
            return [
                "sandbox_profile_network",
                "sandbox_profile_filesystem",
                "rss_watchdog",
                "rlimit_cpu",
                "parent_process_count_check",
                "rlimit_nofile",
                "parent_watchdog",
                "wall_clock_timeout",
            ]
        elif self.platform_name == "win32":
            return [
                "appcontainer_network",
                "appcontainer_filesystem",
                "job_object_memory_limit",
                "job_object_user_time_limit",
                "job_object_active_process_limit",
                "handle_list_inheritance",
                "job_object_kill_on_close",
                "wall_clock_timeout",
            ]
        return ["unsupported_os"]

    def verify_control(self, name: str, active: bool) -> None:
        """Confirm a control is active, or raise SandboxUnavailableError."""
        if name in self._disabled_controls or not active:
            raise SandboxUnavailableError(f"Control verification failed: {name}")

    def verify_all(self, control_status: dict[str, bool]) -> None:
        """Verify that all required controls for this platform are present and True."""
        required = self.get_required_controls()
        for name in required:
            if name in self._disabled_controls:
                raise SandboxUnavailableError(f"Required control disabled or unavailable: {name}")
            if not control_status.get(name, False):
                raise SandboxUnavailableError(f"Required control unavailable: {name}")
