"""Atheris fuzz target for bounded binary AXML parser."""

import sys
from reviewguard.domain.errors import FatalScanError
from reviewguard.domain.models import ScanLimits
from reviewguard.scanning.axml.decoder import parse_axml


def TestOneInput(data: bytes) -> None:
    try:
        parse_axml(data, ScanLimits())
    except FatalScanError:
        pass
    except Exception:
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
