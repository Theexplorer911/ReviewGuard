"""iOS extractors."""

from reviewguard.scanning.extractors.ios.bundle_structure import IosBundleStructureExtractor
from reviewguard.scanning.extractors.ios.info_plist import IosInfoPlistExtractor
from reviewguard.scanning.extractors.ios.privacy_manifest import IosPrivacyManifestExtractor
from reviewguard.scanning.extractors.ios.embedded_components import IosEmbeddedComponentsExtractor
from reviewguard.scanning.extractors.ios.code_signature import IosCodeSignaturePresenceExtractor

__all__ = [
    "IosBundleStructureExtractor",
    "IosInfoPlistExtractor",
    "IosPrivacyManifestExtractor",
    "IosEmbeddedComponentsExtractor",
    "IosCodeSignaturePresenceExtractor",
]
