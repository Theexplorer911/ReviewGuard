"""ApkView for Android APK packages."""

from typing import List, Optional, Tuple
from reviewguard.domain.errors import NoManifestError
from reviewguard.domain.models import Diagnostic, ScanLimits
from reviewguard.scanning.archive.reader import SafeArchiveReader


class ApkView:
    """Scoped view into an Android APK package (archive root)."""

    def __init__(self, reader: SafeArchiveReader, limits: Optional[ScanLimits] = None) -> None:
        self.reader = reader
        self.limits = limits or getattr(reader, "limits", None)
        self._diagnostics: List[Diagnostic] = []

        if not self.reader.has_entry("AndroidManifest.xml"):
            raise NoManifestError("APK package does not contain root AndroidManifest.xml")

    @property
    def scope_prefix(self) -> str:
        return ""

    def exists(self, rel_path: str) -> bool:
        return self.reader.has_entry(rel_path.strip("/"))

    def read_bytes(self, rel_path: str) -> Tuple[Optional[bytes], Optional[str]]:
        return self.reader.read_stream(rel_path.strip("/"))

    def list_dir(self, rel_prefix: str = "") -> List[str]:
        clean = rel_prefix.strip("/")
        return self.reader.list_dir(clean)

    def get_diagnostics(self) -> List[Diagnostic]:
        return list(self._diagnostics)
