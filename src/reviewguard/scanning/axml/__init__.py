"""Binary manifest decoder for Android (AXML)."""

from reviewguard.scanning.axml.decoder import parse_axml, AxmlNode, AxmlAttribute
from reviewguard.scanning.axml.resource_ids import resolve_resource_id, AOSP_ATTR_MAP

__all__ = ["parse_axml", "AxmlNode", "AxmlAttribute", "resolve_resource_id", "AOSP_ATTR_MAP"]
