"""Extractor registry defining extractors for iOS and Android platforms."""

from __future__ import annotations

from typing import Literal
from reviewguard.scanning.extractors.base import Extractor
from reviewguard.scanning.extractors.ios import (
    IosBundleStructureExtractor,
    IosInfoPlistExtractor,
    IosPrivacyManifestExtractor,
    IosEmbeddedComponentsExtractor,
    IosCodeSignaturePresenceExtractor,
)
from reviewguard.scanning.extractors.android import (
    ApkStructureExtractor,
    ApkManifestCoreExtractor,
    ApkManifestPermissionsExtractor,
    ApkManifestComponentsExtractor,
    ApkManifestQueriesExtractor,
)

IOS_EXTRACTORS: tuple[Extractor, ...] = (
    IosBundleStructureExtractor(),
    IosInfoPlistExtractor(),
    IosPrivacyManifestExtractor(),
    IosEmbeddedComponentsExtractor(),
    IosCodeSignaturePresenceExtractor(),
)

ANDROID_EXTRACTORS: tuple[Extractor, ...] = (
    ApkStructureExtractor(),
    ApkManifestCoreExtractor(),
    ApkManifestPermissionsExtractor(),
    ApkManifestComponentsExtractor(),
    ApkManifestQueriesExtractor(),
)


def get_extractors_for_platform(platform: Literal["ios", "android"]) -> tuple[Extractor, ...]:
    """Return immutable sequence of extractors registered for the given platform."""
    if platform == "ios":
        return IOS_EXTRACTORS
    elif platform == "android":
        return ANDROID_EXTRACTORS
    else:
        raise ValueError(f"Unsupported platform: {platform}")
