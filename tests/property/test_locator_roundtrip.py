"""Property-based tests for locator round-trip parsing and serialization."""

from hypothesis import given, strategies as st
from reviewguard.scanning.locator.grammar import build_locator, parse_locator
from reviewguard.scanning.locator.pattern import LOCATOR_PATTERN


# Strategy for valid segments (ASCII alphanumeric and _ -)
ascii_alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
segment_st = st.text(alphabet=st.sampled_from(ascii_alphabet), min_size=1, max_size=16)


@given(
    filename=st.text(alphabet=st.sampled_from(ascii_alphabet), min_size=1, max_size=12).map(lambda s: f"{s}.plist"),
    segments=st.lists(segment_st, min_size=1, max_size=4),
    attr=st.one_of(st.none(), segment_st),
)
def test_locator_roundtrip_property(filename: str, segments: list[str], attr: str | None):
    loc_str = build_locator(source_path=filename, content_segments=segments, attribute=attr)
    if len(loc_str) <= 256 and LOCATOR_PATTERN.match(loc_str):
        parsed = parse_locator(loc_str)
        reconstructed = build_locator(
            source_path=parsed.source_path,
            content_segments=parsed.content_segments,
            attribute=parsed.attribute,
        )
        assert reconstructed == loc_str
