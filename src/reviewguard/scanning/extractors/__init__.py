"""Extractors module providing the base protocol and platform registries."""

from reviewguard.scanning.extractors.base import (
    ExtractContext,
    ExtractOutput,
    Extractor,
)
from reviewguard.scanning.extractors.registry import (
    ANDROID_EXTRACTORS,
    IOS_EXTRACTORS,
    get_extractors_for_platform,
)

__all__ = [
    "ExtractContext",
    "ExtractOutput",
    "Extractor",
    "ANDROID_EXTRACTORS",
    "IOS_EXTRACTORS",
    "get_extractors_for_platform",
]
