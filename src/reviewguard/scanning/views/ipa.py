"""AppBundleView for iOS IPA packages."""

from typing import List, Optional, Tuple
from reviewguard.domain.errors import (
    InfoPlistUnreadableError,
    MultipleAppBundlesError,
    NoAppBundleError,
)
from reviewguard.domain.gaps import ARCHIVE_OUTSIDE_PAYLOAD
from reviewguard.domain.models import Diagnostic, ScanLimits
from reviewguard.scanning.archive.reader import SafeArchiveReader


class AppBundleView:
    """Scoped view into an iOS App Bundle under Payload/<Name>.app/."""

    def __init__(self, reader: SafeArchiveReader, limits: Optional[ScanLimits] = None) -> None:
        self.reader = reader
        self.limits = limits or getattr(reader, "limits", None)
        self._diagnostics: List[Diagnostic] = []

        # Find app bundles under Payload/
        app_bundles = set()
        has_outside_payload = False

        for entry_name in reader.entries.keys():
            parts = entry_name.split("/")
            if parts and parts[0] == "Payload":
                if len(parts) >= 2 and parts[1].endswith(".app"):
                    app_bundles.add(parts[1])
            else:
                has_outside_payload = True

        if len(app_bundles) == 0:
            raise NoAppBundleError("Archive contains no Payload/<Name>.app/ bundle")
        if len(app_bundles) > 1:
            raise MultipleAppBundlesError(
                f"Archive contains multiple app bundles: {sorted(app_bundles)}"
            )

        self.bundle_name = next(iter(app_bundles))
        self._scope = f"Payload/{self.bundle_name}"

        if has_outside_payload:
            self._diagnostics.append(
                Diagnostic(
                    code=ARCHIVE_OUTSIDE_PAYLOAD,
                    locator=None,
                    detail="Archive contains entries outside the Payload/ directory",
                )
            )

        # Info.plist must exist and be readable
        info_plist_path = f"{self._scope}/Info.plist"
        if not self.reader.has_entry(info_plist_path):
            raise InfoPlistUnreadableError(f"Missing {info_plist_path} in app bundle")

        # Verify readability
        content, gap = self.reader.read_stream(info_plist_path)
        if content is None or gap:
            raise InfoPlistUnreadableError(f"Cannot read {info_plist_path}: {gap}")

    @property
    def scope_prefix(self) -> str:
        return self._scope

    def _resolve(self, rel_path: str) -> str:
        clean = rel_path.strip("/")
        return f"{self._scope}/{clean}" if clean else self._scope

    def exists(self, rel_path: str) -> bool:
        return self.reader.has_entry(self._resolve(rel_path))

    def read_bytes(self, rel_path: str) -> Tuple[Optional[bytes], Optional[str]]:
        return self.reader.read_stream(self._resolve(rel_path))

    def list_dir(self, rel_prefix: str = "") -> List[str]:
        full_prefix = self._resolve(rel_prefix)
        raw_list = self.reader.list_dir(full_prefix)
        # Strip scope prefix
        prefix_len = len(self._scope) + 1
        return [item[prefix_len:] for item in raw_list if len(item) > prefix_len]

    def get_diagnostics(self) -> List[Diagnostic]:
        return list(self._diagnostics)

    def get_entry_gap(self, rel_path: str) -> Optional[str]:
        """Check if an entry or its parent scope has a recorded coverage gap in the reader index."""
        target = self._resolve(rel_path)
        if hasattr(self.reader, "gaps"):
            for path, reason in self.reader.gaps:
                if path == target or path == self._scope:
                    return reason
        return None

    @property
    def is_scope_complete(self) -> bool:
        """Returns False if any archive index gaps affect this bundle's scope."""
        if hasattr(self.reader, "gaps"):
            for path, _ in self.reader.gaps:
                if path == self._scope:
                    return False
        return True
