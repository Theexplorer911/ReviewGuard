"""Locator grammar parser and serializer."""

from dataclasses import dataclass
from typing import List, Optional, Union
from reviewguard.scanning.locator.pattern import is_valid_locator


@dataclass(frozen=True)
class PathSegment:
    value: Union[str, int]
    filter_value: Optional[str] = None  # for name=value syntax
    is_attribute: bool = False           # for @attribute syntax


@dataclass(frozen=True)
class ParsedLocator:
    file_path: str
    content_path: Optional[str]
    segments: List[PathSegment]

    @property
    def source_path(self) -> str:
        return self.file_path

    @property
    def content_segments(self) -> List[str]:
        return [
            f"{s.value}={s.filter_value}" if s.filter_value is not None else str(s.value)
            for s in self.segments
            if not s.is_attribute
        ]

    @property
    def attribute(self) -> Optional[str]:
        for s in self.segments:
            if s.is_attribute:
                return str(s.value)
        return None


def parse_locator(locator: str) -> ParsedLocator:
    """Parse a locator string into its constituent parts."""
    if not is_valid_locator(locator):
        raise ValueError(f"Invalid locator syntax or length: {locator}")

    if "#" in locator:
        file_part, content_part = locator.split("#", 1)
    else:
        file_part, content_part = locator, None

    segments: List[PathSegment] = []
    if content_part:
        raw_segments = content_part.split("/")
        for seg in raw_segments:
            if not seg:
                continue
            if "@" in seg:
                base, attr = seg.split("@", 1)
                if base:
                    if "=" in base:
                        elem, val = base.split("=", 1)
                        segments.append(PathSegment(value=elem, filter_value=val))
                    else:
                        segments.append(PathSegment(value=base))
                segments.append(PathSegment(value=attr, is_attribute=True))
            elif "=" in seg:
                elem, val = seg.split("=", 1)
                segments.append(PathSegment(value=elem, filter_value=val))
            elif seg.isdigit():
                segments.append(PathSegment(value=int(seg)))
            else:
                segments.append(PathSegment(value=seg))

    return ParsedLocator(file_path=file_part, content_path=content_part, segments=segments)


def build_locator(
    file_path: Optional[str] = None,
    content_path: Optional[str] = None,
    source_path: Optional[str] = None,
    content_segments: Optional[List[str]] = None,
    attribute: Optional[str] = None,
) -> str:
    """Build and validate a locator string."""
    base_path = file_path or source_path or ""
    if content_segments is not None:
        cp = "/".join(str(s) for s in content_segments)
        if attribute:
            cp = f"{cp}@{attribute}" if cp else f"@{attribute}"
        content_path = cp

    if content_path:
        loc = f"{base_path}#{content_path}"
    else:
        loc = base_path

    if not is_valid_locator(loc):
        raise ValueError(f"Constructed locator violates pattern or length: {loc}")
    return loc
