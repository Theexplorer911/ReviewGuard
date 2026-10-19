"""Tests for worker handle inheritance bounds."""

import os
import sys
import pytest


def test_handle_inheritance_protocol():
    """Verify handle inheritance configuration constraints."""
    if sys.platform == "win32":
        from reviewguard.scanning.worker.windows import WindowsIsolationManager
        mgr = WindowsIsolationManager()
        # Verify active control keys
        assert "handle_list_inheritance" in mgr.active_controls
        assert "job_object_memory_limit" in mgr.active_controls
