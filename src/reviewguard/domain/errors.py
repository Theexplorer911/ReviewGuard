"""Fatal scanner error codes and typed exceptions."""

class FatalScanError(Exception):
    """Base class for all fatal scan errors."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


class NotFoundError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_NOT_FOUND", detail)


class TooLargeError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_TOO_LARGE", detail)


class UnsupportedTypeError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_UNSUPPORTED_TYPE", detail)


class TypeMismatchError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_TYPE_MISMATCH", detail)


class CorruptError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_CORRUPT", detail)


CorruptArtifactError = CorruptError


class UnsafeEntry(FatalScanError):
    def __init__(self, code: str = "E_ZIP_SLIP", detail: str = "") -> None:
        super().__init__(code, detail)


class ZipSlipError(UnsafeEntry):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_ZIP_SLIP", detail)


class ZipBombError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_ZIP_BOMB", detail)


class DuplicateEntryError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_DUPLICATE_ENTRY", detail)


class TooManyEntriesError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_TOO_MANY_ENTRIES", detail)


class NoAppBundleError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_NO_APP_BUNDLE", detail)


class MultipleAppBundlesError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_MULTIPLE_APP_BUNDLES", detail)


class InfoPlistUnreadableError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_INFO_PLIST_UNREADABLE", detail)


class NoManifestError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_NO_MANIFEST", detail)


class ManifestUnreadableError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_MANIFEST_UNREADABLE", detail)


class TimeoutError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_TIMEOUT", detail)


class ExtractorOomError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_EXTRACTOR_OOM", detail)


class ExtractorCrashError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_EXTRACTOR_CRASH", detail)


class OutputTooLargeError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_OUTPUT_TOO_LARGE", detail)


class SandboxUnavailableError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_SANDBOX_UNAVAILABLE", detail)


class ExtractorFailedError(FatalScanError):
    def __init__(self, detail: str = "") -> None:
        super().__init__("E_EXTRACTOR_CRASH", detail)


ERROR_CODES: tuple[str, ...] = (
    "E_NOT_FOUND",
    "E_TOO_LARGE",
    "E_UNSUPPORTED_TYPE",
    "E_TYPE_MISMATCH",
    "E_CORRUPT",
    "E_ZIP_SLIP",
    "E_ZIP_BOMB",
    "E_DUPLICATE_ENTRY",
    "E_TOO_MANY_ENTRIES",
    "E_NO_APP_BUNDLE",
    "E_MULTIPLE_APP_BUNDLES",
    "E_INFO_PLIST_UNREADABLE",
    "E_NO_MANIFEST",
    "E_MANIFEST_UNREADABLE",
    "E_TIMEOUT",
    "E_EXTRACTOR_OOM",
    "E_EXTRACTOR_CRASH",
    "E_OUTPUT_TOO_LARGE",
    "E_SANDBOX_UNAVAILABLE",
)
