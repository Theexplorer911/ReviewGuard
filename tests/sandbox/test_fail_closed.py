"""Tests for sandbox fail-closed behavior on missing or disabled controls."""

import pytest
from reviewguard.domain.errors import SandboxUnavailableError
from reviewguard.scanning.worker.controls import ControlSet


def test_control_set_fail_closed_on_disabled_control():
    control_set = ControlSet()
    required = control_set.get_required_controls()
    assert len(required) > 0

    # Simulate each control disabled one by one
    for ctrl in required:
        control_set.disable_control_for_testing(ctrl)
        with pytest.raises(SandboxUnavailableError, match=ctrl):
            control_set.verify_all({c: True for c in required})
        control_set.enable_control_for_testing(ctrl)


def test_control_set_fails_when_control_inactive():
    control_set = ControlSet()
    required = control_set.get_required_controls()
    if required:
        target = required[0]
        status = {c: True for c in required}
        status[target] = False
        with pytest.raises(SandboxUnavailableError, match=target):
            control_set.verify_all(status)
