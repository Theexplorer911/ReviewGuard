"""Sandbox resource limit tests."""

import pytest
from reviewguard.domain.errors import OutputTooLargeError, TimeoutError
from reviewguard.domain.models import ScanLimits


def test_scan_limits_defaults():
    limits = ScanLimits()
    assert limits.max_input_bytes == 4 * 1024 * 1024 * 1024
    assert limits.max_entries == 100_000
    assert limits.wall_clock_seconds == 900
    assert limits.worker_memory_bytes == 1024 * 1024 * 1024
    assert limits.max_stdout_bytes == 64 * 1024 * 1024
