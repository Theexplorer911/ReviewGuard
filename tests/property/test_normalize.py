"""Property-based tests for normalize_member_name using Hypothesis."""

from hypothesis import given, strategies as st
import pytest
from reviewguard.domain.errors import UnsafeEntry
from reviewguard.scanning.archive.normalize import normalize_member_name


@given(st.text())
def test_normalize_properties(raw: str):
    try:
        norm = normalize_member_name(raw)
        # Property 1: Output never starts with '/'
        assert not norm.startswith("/")
        # Property 2: Output never contains '\'
        assert "\\" not in norm
        # Property 3: Output never contains '..' path segment
        parts = norm.split("/")
        assert ".." not in parts
        assert "." not in parts
        # Property 4: Output contains no control characters
        assert all(ord(c) >= 0x20 for c in norm)
    except UnsafeEntry:
        # Rejected hostile input is safe and valid behavior
        pass
