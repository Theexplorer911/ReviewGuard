"""Property-based tests for observation value truncation using Hypothesis."""

from hypothesis import given, strategies as st
from reviewguard.scanning.observations.truncation import truncate_observation_value


@given(st.text(), st.integers(min_value=1, max_value=8192))
def test_truncation_bound_and_valid_utf8(text: str, max_bytes: int):
    val, truncated = truncate_observation_value(text, max_bytes=max_bytes)
    assert isinstance(val, str)
    encoded = val.encode("utf-8")
    assert len(encoded) <= max_bytes
    # Must decode back cleanly as UTF-8 without error
    assert encoded.decode("utf-8") == val
    if not truncated:
        assert val == text
    else:
        assert len(text.encode("utf-8")) > max_bytes
