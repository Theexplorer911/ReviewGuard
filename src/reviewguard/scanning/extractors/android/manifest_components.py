"""Android manifest components extractor (activities, services, receivers, providers)."""

from reviewguard.domain.canonical import canonical_json_str
from reviewguard.domain.models import Observation
from reviewguard.scanning.axml.decoder import parse_axml
from reviewguard.scanning.extractors.base import ExtractContext, ExtractOutput
from reviewguard.scanning.observations.ids import generate_observation_id
from reviewguard.scanning.views.base import ArchiveView


class ApkManifestComponentsExtractor:
    name: str = "apk_manifest_components"
    version: str = "1.0.0"
    platforms = frozenset(["android"])

    COMPONENT_TAGS = ("activity", "service", "receiver", "provider", "activity-alias")

    def run(self, view: ArchiveView, ctx: ExtractContext) -> ExtractOutput:
        out = ExtractOutput()
        manifest_data, gap = view.read_bytes("AndroidManifest.xml")
        if gap or manifest_data is None:
            return out

        try:
            root, _ = parse_axml(manifest_data, ctx.limits)
        except Exception:
            return out

        source_path = "AndroidManifest.xml"

        # Find <application> tag
        app_node = next((c for c in root.children if c.name == "application"), None)
        if not app_node:
            return out

        for comp in app_node.children:
            if comp.name in self.COMPONENT_TAGS:
                name = comp.attributes.get("android:name") or comp.attributes.get("name")
                if not name:
                    continue

                # Attributes: exported (explicit only), enabled, permission
                exported = comp.attributes.get("android:exported")
                enabled = comp.attributes.get("android:enabled")
                perm = comp.attributes.get("android:permission")

                # Intent filters
                intent_filters = []
                for sub in comp.children:
                    if sub.name == "intent-filter":
                        actions = [
                            f.attributes.get("android:name")
                            for f in sub.children
                            if f.name == "action" and f.attributes.get("android:name")
                        ]
                        categories = [
                            f.attributes.get("android:name")
                            for f in sub.children
                            if f.name == "category" and f.attributes.get("android:name")
                        ]
                        data_tags = [
                            {
                                "scheme": f.attributes.get("android:scheme"),
                                "host": f.attributes.get("android:host"),
                            }
                            for f in sub.children
                            if f.name == "data"
                        ]
                        intent_filters.append(
                            {
                                "actions": sorted(actions),
                                "categories": sorted(categories),
                                "data": data_tags,
                            }
                        )

                comp_summary = {
                    "component_type": comp.name,
                    "name": name,
                    "exported": exported,
                    "enabled": enabled,
                    "has_intent_filter": len(intent_filters) > 0,
                    "intent_filters": intent_filters,
                    "permission": perm,
                }

                loc = f"AndroidManifest.xml#application/{comp.name}={name}"
                obs_id = generate_observation_id(
                    ctx.artifact_sha256, self.name, self.version, comp.name, loc, source_path
                )
                out.observations.append(
                    Observation(
                        id=obs_id,
                        kind=comp.name,
                        locator=loc,
                        value=canonical_json_str(comp_summary),
                        source_path=source_path,
                        extractor=self.name,
                        extractor_version=self.version,
                    )
                )

        return out
