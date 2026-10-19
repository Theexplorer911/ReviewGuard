"""Android manifest queries extractor.

Emits declarations found under <queries>:
- <package android:name="...">
- <intent> declarations (action, data, category)
- <provider android:authorities="...">
"""

from __future__ import annotations

from typing import Any

from reviewguard.domain.gaps import REASON_RESOURCE_REF_UNRESOLVED
from reviewguard.domain.models import CoverageGap, Observation
from reviewguard.scanning.archive.reader import SafeArchiveReader
from reviewguard.scanning.axml.decoder import AxmlElement, parse_axml
from reviewguard.domain.errors import ManifestUnreadableError
from reviewguard.scanning.extractors.base import ExtractContext, ExtractOutput
from reviewguard.scanning.observations.ids import generate_observation_id
from reviewguard.scanning.observations.truncation import truncate_observation_value
from reviewguard.scanning.views.base import ArchiveView


class ApkManifestQueriesExtractor:
    name: str = "apk_manifest_queries"
    version: str = "1.0.0"
    platforms: frozenset[str] = frozenset(["android"])

    def run(self, view: ArchiveView, ctx: ExtractContext) -> ExtractOutput:
        source_path = "AndroidManifest.xml"
        if not view.reader.has_entry(source_path):
            return ExtractOutput()

        manifest_data = view.reader.read_entry(
            source_path,
            max_bytes=ctx.limits.max_entry_read_bytes,
        )

        try:
            root, _ = parse_axml(manifest_data, ctx.limits)
        except Exception:
            raise ManifestUnreadableError("Failed to parse binary AndroidManifest.xml")

        observations: list[Observation] = []
        coverage_gaps: list[CoverageGap] = []

        manifest_elem = root if root.tag == "manifest" else root.find_child("manifest")
        if manifest_elem is None:
            manifest_elem = root

        # Look for <queries> children under <manifest>
        queries_nodes = [c for c in manifest_elem.children if c.tag == "queries"]

        for q_idx, q_elem in enumerate(queries_nodes):
            queries_loc = f"{source_path}#manifest/queries/{q_idx}" if len(queries_nodes) > 1 else f"{source_path}#manifest/queries"

            for c_idx, child in enumerate(q_elem.children):
                tag = child.tag
                if tag == "package":
                    pkg_name = child.get_attribute("name") or child.get_attribute("android:name")
                    if pkg_name:
                        if isinstance(pkg_name, str) and pkg_name.startswith("@"):
                            coverage_gaps.append(
                                CoverageGap(
                                    locator=f"{queries_loc}/package/{c_idx}@android:name",
                                    reason=REASON_RESOURCE_REF_UNRESOLVED,
                                )
                            )
                        loc = f"{queries_loc}/package={pkg_name}"
                        val, trunc = truncate_observation_value(pkg_name, ctx.limits.max_observation_value_bytes)
                        obs_id = generate_observation_id(
                            artifact_sha256=ctx.artifact_sha256,
                            extractor=self.name,
                            extractor_version=self.version,
                            kind="queries_package",
                            locator=loc,
                            source_path=source_path,
                            source_offset=None,
                        )
                        observations.append(
                            Observation(
                                id=obs_id,
                                kind="queries_package",
                                locator=loc,
                                value=val,
                                value_truncated=trunc,
                                source_path=source_path,
                                source_offset=None,
                                extractor=self.name,
                                extractor_version=self.version,
                            )
                        )

                elif tag == "provider":
                    auth = child.get_attribute("authorities") or child.get_attribute("android:authorities")
                    if auth:
                        loc = f"{queries_loc}/provider/{c_idx}@android:authorities"
                        val, trunc = truncate_observation_value(auth, ctx.limits.max_observation_value_bytes)
                        obs_id = generate_observation_id(
                            artifact_sha256=ctx.artifact_sha256,
                            extractor=self.name,
                            extractor_version=self.version,
                            kind="queries_provider_authority",
                            locator=loc,
                            source_path=source_path,
                            source_offset=None,
                        )
                        observations.append(
                            Observation(
                                id=obs_id,
                                kind="queries_provider_authority",
                                locator=loc,
                                value=val,
                                value_truncated=trunc,
                                source_path=source_path,
                                source_offset=None,
                                extractor=self.name,
                                extractor_version=self.version,
                            )
                        )

                elif tag == "intent":
                    intent_loc = f"{queries_loc}/intent/{c_idx}"
                    # Scan intent action, category, data
                    for sub in child.children:
                        if sub.tag == "action":
                            act_name = sub.get_attribute("name") or sub.get_attribute("android:name")
                            if act_name:
                                loc = f"{intent_loc}/action={act_name}"
                                val, trunc = truncate_observation_value(act_name, ctx.limits.max_observation_value_bytes)
                                obs_id = generate_observation_id(
                                    artifact_sha256=ctx.artifact_sha256,
                                    extractor=self.name,
                                    extractor_version=self.version,
                                    kind="queries_intent_action",
                                    locator=loc,
                                    source_path=source_path,
                                    source_offset=None,
                                )
                                observations.append(
                                    Observation(
                                        id=obs_id,
                                        kind="queries_intent_action",
                                        locator=loc,
                                        value=val,
                                        value_truncated=trunc,
                                        source_path=source_path,
                                        source_offset=None,
                                        extractor=self.name,
                                        extractor_version=self.version,
                                    )
                                )
                        elif sub.tag == "data":
                            for attr in ("scheme", "host", "mimeType"):
                                full_attr = f"android:{attr}"
                                val = sub.get_attribute(attr) or sub.get_attribute(full_attr)
                                if val is not None:
                                    loc = f"{intent_loc}/data@{full_attr}"
                                    val_str, trunc = truncate_observation_value(str(val), ctx.limits.max_observation_value_bytes)
                                    obs_id = generate_observation_id(
                                        artifact_sha256=ctx.artifact_sha256,
                                        extractor=self.name,
                                        extractor_version=self.version,
                                        kind=f"queries_intent_data_{attr.lower()}",
                                        locator=loc,
                                        source_path=source_path,
                                        source_offset=None,
                                    )
                                    observations.append(
                                        Observation(
                                            id=obs_id,
                                            kind=f"queries_intent_data_{attr.lower()}",
                                            locator=loc,
                                            value=val_str,
                                            value_truncated=trunc,
                                            source_path=source_path,
                                            source_offset=None,
                                            extractor=self.name,
                                            extractor_version=self.version,
                                        )
                                    )

        return ExtractOutput(
            observations=tuple(observations),
            coverage_gaps=tuple(coverage_gaps),
            diagnostics=(),
        )
