"""Android extractors module."""

from reviewguard.scanning.extractors.android.structure import ApkStructureExtractor
from reviewguard.scanning.extractors.android.manifest_core import ApkManifestCoreExtractor
from reviewguard.scanning.extractors.android.manifest_permissions import ApkManifestPermissionsExtractor
from reviewguard.scanning.extractors.android.manifest_components import ApkManifestComponentsExtractor
from reviewguard.scanning.extractors.android.manifest_queries import ApkManifestQueriesExtractor

__all__ = [
    "ApkStructureExtractor",
    "ApkManifestCoreExtractor",
    "ApkManifestPermissionsExtractor",
    "ApkManifestComponentsExtractor",
    "ApkManifestQueriesExtractor",
]
