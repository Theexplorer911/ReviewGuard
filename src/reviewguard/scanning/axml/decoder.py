"""Bounded Android Binary XML (AXML) parser."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from reviewguard.domain.errors import ManifestUnreadableError
from reviewguard.domain.gaps import AXML_TOO_DEEP
from reviewguard.domain.models import ScanLimits
from reviewguard.scanning.axml.bounds import BoundedReader
from reviewguard.scanning.axml.resource_ids import resolve_resource_id
from reviewguard.scanning.axml.strings import StringPool, parse_string_pool

RES_XML_TYPE = 0x00080003
CHUNK_STRING_POOL = 0x0001
CHUNK_RESOURCE_MAP = 0x0180
CHUNK_START_NAMESPACE = 0x0100
CHUNK_END_NAMESPACE = 0x0101
CHUNK_START_ELEMENT = 0x0102
CHUNK_END_ELEMENT = 0x0103
CHUNK_CDATA = 0x0104

# Typed value types
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12


@dataclass
class AxmlAttribute:
    name: str
    raw_value: Optional[str]
    typed_value: Any
    res_id: Optional[int] = None


@dataclass
class AxmlNode:
    name: str
    attributes: Dict[str, Any] = field(default_factory=dict)
    raw_attributes: List[AxmlAttribute] = field(default_factory=list)
    children: List["AxmlNode"] = field(default_factory=list)

    @property
    def tag(self) -> str:
        return self.name

    def get_attribute(self, attr_name: str) -> Any:
        return self.attributes.get(attr_name)

    def find_child(self, tag_name: str) -> Optional["AxmlNode"]:
        for child in self.children:
            if child.name == tag_name:
                return child
        return None


AxmlElement = AxmlNode


def parse_axml(data: bytes, limits: ScanLimits) -> Tuple[AxmlNode, List[Tuple[str, str]]]:
    """Parse Android binary XML.

    Returns (root_node, coverage_gaps).
    Raises ManifestUnreadableError on parsing failure.
    """
    if len(data) < 8:
        raise ManifestUnreadableError("Manifest data too short to contain AXML header")

    reader = BoundedReader(data)
    doc_type = reader.read_u32()
    if doc_type != RES_XML_TYPE:
        raise ManifestUnreadableError(f"Invalid AXML magic {hex(doc_type)}")

    doc_size = reader.read_u32()
    if doc_size > reader.length:
        raise ManifestUnreadableError("AXML document size header exceeds file length")

    string_pool: Optional[StringPool] = None
    resource_ids: List[int] = []
    element_stack: List[AxmlNode] = []
    root_node: Optional[AxmlNode] = None
    gaps: List[Tuple[str, str]] = []

    max_chunks = 100_000
    chunk_counter = 0

    while reader.remaining() >= 8:
        chunk_counter += 1
        if chunk_counter > max_chunks:
            raise ManifestUnreadableError("Excessive chunk count in AXML")

        chunk_start = reader.tell()
        chunk_type = reader.read_u16()
        header_size = reader.read_u16()
        chunk_size = reader.read_u32()

        if chunk_size < 8 or chunk_start + chunk_size > reader.length:
            raise ManifestUnreadableError(f"Invalid chunk size {chunk_size} at offset {chunk_start}")

        if chunk_type == CHUNK_STRING_POOL:
            reader.seek(chunk_start)
            string_pool = parse_string_pool(reader, limits.max_axml_string_pool_entries)

        elif chunk_type == CHUNK_RESOURCE_MAP:
            entry_count = (chunk_size - header_size) // 4
            resource_ids = [reader.read_u32() for _ in range(entry_count)]
            reader.seek(chunk_start + chunk_size)

        elif chunk_type == CHUNK_START_NAMESPACE:
            reader.seek(chunk_start + chunk_size)

        elif chunk_type == CHUNK_END_NAMESPACE:
            reader.seek(chunk_start + chunk_size)

        elif chunk_type == CHUNK_START_ELEMENT:
            if not string_pool:
                raise ManifestUnreadableError("START_ELEMENT encountered before StringPool")

            line_number = reader.read_u32()
            comment_idx = reader.read_u32()
            ns_idx = reader.read_i32()
            name_idx = reader.read_u32()

            attr_start = reader.read_u16()
            attr_size = reader.read_u16()
            attr_count = reader.read_u16()
            id_idx = reader.read_u16()
            class_idx = reader.read_u16()
            style_idx = reader.read_u16()

            if attr_count > limits.max_axml_attributes_per_element:
                raise ManifestUnreadableError(
                    f"Attribute count {attr_count} exceeds maximum {limits.max_axml_attributes_per_element}"
                )

            elem_name = string_pool.get(name_idx)
            current_depth = len(element_stack) + 1

            if current_depth > limits.max_axml_element_depth:
                gaps.append((f"AndroidManifest.xml#{elem_name}", AXML_TOO_DEEP))

            node = AxmlNode(name=elem_name)

            # Parse attributes
            for _ in range(attr_count):
                a_ns = reader.read_i32()
                a_name_idx = reader.read_u32()
                a_raw_val_idx = reader.read_i32()
                a_typed_size = reader.read_u16()
                a_typed_res0 = reader.read_bytes(1)[0]
                a_typed_data_type = reader.read_bytes(1)[0]
                a_typed_data = reader.read_u32()

                attr_name = string_pool.get(a_name_idx)
                raw_val = string_pool.get(a_raw_val_idx) if a_raw_val_idx >= 0 else None

                # Resolve resource ID if present in map
                res_id = resource_ids[a_name_idx] if a_name_idx < len(resource_ids) else None
                if res_id:
                    attr_name = resolve_resource_id(res_id)

                val: Any = raw_val
                if a_typed_data_type == TYPE_INT_BOOLEAN:
                    val = bool(a_typed_data)
                elif a_typed_data_type in (TYPE_INT_DEC, TYPE_INT_HEX):
                    val = a_typed_data
                elif a_typed_data_type == TYPE_REFERENCE:
                    val = f"@0x{a_typed_data:08x}"

                node.attributes[attr_name] = val
                node.raw_attributes.append(
                    AxmlAttribute(
                        name=attr_name,
                        raw_value=raw_val,
                        typed_value=val,
                        res_id=res_id,
                    )
                )

            if element_stack:
                element_stack[-1].children.append(node)
            else:
                root_node = node

            element_stack.append(node)
            reader.seek(chunk_start + chunk_size)

        elif chunk_type == CHUNK_END_ELEMENT:
            if element_stack:
                element_stack.pop()
            reader.seek(chunk_start + chunk_size)

        else:
            reader.seek(chunk_start + chunk_size)

    if root_node is None:
        raise ManifestUnreadableError("Manifest contained no valid root element")

    return root_node, gaps
