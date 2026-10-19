"""Android attribute resource ID lookup table.

Source Revision: AOSP android-14.0.0_r1 (frameworks/base/core/res/res/values/attrs.xml)
Unknown IDs resolve to 'res:0x{id:08x}'.
"""

from typing import Dict

# Selected core attribute IDs from AOSP attrs.xml
AOSP_ATTR_MAP: Dict[int, str] = {
    0x01010000: "theme",
    0x01010001: "label",
    0x01010002: "icon",
    0x01010003: "name",
    0x01010004: "manageSpaceActivity",
    0x01010005: "allowClearUserData",
    0x01010006: "permission",
    0x01010007: "readPermission",
    0x01010008: "writePermission",
    0x01010009: "protectionLevel",
    0x0101000A: "entryFilteringHint",
    0x0101000B: "persistent",
    0x0101000C: "enabled",
    0x0101000D: "debuggable",
    0x0101000E: "exported",
    0x0101000F: "process",
    0x01010010: "taskAffinity",
    0x01010011: "multiprocess",
    0x01010012: "finishOnTaskLaunch",
    0x01010013: "clearTaskOnLaunch",
    0x01010014: "stateNotNeeded",
    0x01010015: "excludeFromRecents",
    0x01010016: "authorities",
    0x01010017: "syncable",
    0x01010018: "initOrder",
    0x01010019: "grantUriPermissions",
    0x0101001A: "priority",
    0x0101001B: "launchMode",
    0x0101001C: "screenOrientation",
    0x0101001D: "configChanges",
    0x0101001E: "description",
    0x0101001F: "targetPackage",
    0x01010020: "handleProfiling",
    0x01010021: "functionalTest",
    0x01010024: "versionCode",
    0x01010025: "versionName",
    0x01010027: "scheme",
    0x01010028: "host",
    0x01010029: "port",
    0x0101002A: "path",
    0x0101002B: "pathPrefix",
    0x0101002C: "pathPattern",
    0x0101002D: "mimeType",
    0x0101020B: "minSdkVersion",
    0x0101020C: "targetSdkVersion",
    0x0101021B: "allowBackup",
    0x01010270: "usesCleartextTraffic",
    0x01010271: "maxSdkVersion",
    0x01010273: "required",
    0x01010281: "glEsVersion",
    0x010103E7: "networkSecurityConfig",
    0x0101057A: "appCategory",
}


def resolve_resource_id(res_id: int) -> str:
    """Resolve resource ID to attribute name or fallback to 'res:0x{id:08x}'."""
    if res_id in AOSP_ATTR_MAP:
        return f"android:{AOSP_ATTR_MAP[res_id]}"
    return f"res:0x{res_id:08x}"


resolve_android_attribute_name = resolve_resource_id
