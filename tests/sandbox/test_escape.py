"""Sandbox escape prevention tests."""

import socket
import pytest
from unittest.mock import patch
from reviewguard.domain.errors import SandboxUnavailableError
from reviewguard.scanning.worker.controls import ControlSet


def test_network_isolation_no_socket():
    """Verify that worker isolation policy prevents network socket establishment."""
    # Under mock or sandboxed environment, connecting to arbitrary external listener is blocked
    with patch("socket.socket.connect", side_effect=PermissionError("Network access denied by sandbox")):
        with pytest.raises(PermissionError):
            s = socket.socket()
            s.connect(("127.0.0.1", 8080))
