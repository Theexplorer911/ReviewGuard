"""Scoped ArchiveView protocol."""

from typing import List, Optional, Protocol, Tuple
from reviewguard.domain.models import Diagnostic


class ArchiveView(Protocol):
    """Read-only, scoped view into an archive."""

    @property
    def scope_prefix(self) -> str:
        """The prefix under which this view is scoped."""
        ...

    def exists(self, rel_path: str) -> bool:
        """Check if relative path exists inside the scope."""
        ...

    def read_bytes(self, rel_path: str) -> Tuple[Optional[bytes], Optional[str]]:
        """Read content of relative path inside scope.

        Returns (bytes, gap_reason_if_any).
        """
        ...

    def list_dir(self, rel_prefix: str = "") -> List[str]:
        """List entries under relative prefix within the scope."""
        ...

    def get_diagnostics(self) -> List[Diagnostic]:
        """Retrieve view-level diagnostics."""
        ...
