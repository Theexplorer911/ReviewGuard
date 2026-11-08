"""Coverage gap and diagnostic reason codes."""

# Coverage gap codes (scan continues)
ENCRYPTED_ENTRY: str = "encrypted_entry"
UNSUPPORTED_ENTRY_TYPE: str = "unsupported_entry_type"
SIZE_LIMIT: str = "size_limit"
NESTED_ARCHIVE_DEPTH: str = "nested_archive_depth"
MACHO_PARSING_DEFERRED: str = "macho_parsing_deferred"
ENTITLEMENTS_DECODING_DEFERRED: str = "entitlements_decoding_deferred"
XXE_REJECTED: str = "xxe_rejected"
PLIST_TOO_DEEP: str = "plist_too_deep"
PARSE_ERROR: str = "parse_error"
EXTRACTOR_FAILED: str = "extractor_failed"
APK_SIGNATURE_UNVERIFIED: str = "apk_signature_unverified"
DEX_PARSING_DEFERRED: str = "dex_parsing_deferred"
RESOURCES_PARSING_DEFERRED: str = "resources_parsing_deferred"
NATIVE_LIB_PARSING_DEFERRED: str = "native_lib_parsing_deferred"
RESOURCE_REFERENCE_UNRESOLVED: str = "resource_reference_unresolved"
AXML_TOO_DEEP: str = "axml_too_deep"
EXTERNAL_EVIDENCE_MISSING: str = "external_evidence_missing"

# Diagnostic codes (warnings)
ARCHIVE_SYMLINK_RECORDED: str = "archive_symlink_recorded"
ARCHIVE_OUTSIDE_PAYLOAD: str = "archive_outside_payload"
CASE_COLLISION: str = "case_collision"

REASON_RESOURCE_REF_UNRESOLVED = RESOURCE_REFERENCE_UNRESOLVED
REASON_EXTRACTOR_FAILED = EXTRACTOR_FAILED
