"""Atheris fuzz target for safe archive reader."""

import io
import sys
from reviewguard.domain.errors import FatalScanError
from reviewguard.domain.models import ScanLimits
from reviewguard.scanning.archive.reader import SafeArchiveReader


def TestOneInput(data: bytes) -> None:
    try:
        reader = SafeArchiveReader(io.BytesIO(data), ScanLimits())
        for member in reader.index.entries:
            try:
                reader.read_entry(member)
            except FatalScanError:
                pass
    except FatalScanError:
        pass


if __name__ == "__main__":
    try:
        import atheris
        atheris.instrument_all()
        atheris.Setup(sys.argv, TestOneInput)
        atheris.Fuzz()
    except ImportError:
        # Fallback smoke run when atheris is not installed
        TestOneInput(b"dummy")
