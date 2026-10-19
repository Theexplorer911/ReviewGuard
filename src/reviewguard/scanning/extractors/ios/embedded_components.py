"""iOS embedded frameworks and plugins extractor."""

from reviewguard.domain.canonical import canonical_json_str
from reviewguard.domain.models import Observation
from reviewguard.scanning.extractors.base import ExtractContext, ExtractOutput
from reviewguard.scanning.observations.ids import generate_observation_id
from reviewguard.scanning.views.base import ArchiveView


class IosEmbeddedComponentsExtractor:
    name: str = "ios_embedded_components"
    version: str = "1.0.0"
    platforms = frozenset(["ios"])

    def run(self, view: ArchiveView, ctx: ExtractContext) -> ExtractOutput:
        out = ExtractOutput()
        app_entries = view.list_dir()

        # Find unique components under Frameworks/ and PlugIns/
        components = set()
        for entry in app_entries:
            parts = entry.split("/")
            if len(parts) >= 2 and parts[0] in ("Frameworks", "PlugIns"):
                components.add((parts[0], parts[1]))

        for parent_dir, comp_name in sorted(components):
            comp_prefix = f"{parent_dir}/{comp_name}"
            has_info_plist = view.exists(f"{comp_prefix}/Info.plist")
            has_privacy_manifest = view.exists(f"{comp_prefix}/PrivacyInfo.xcprivacy")

            comp_data = {
                "has_info_plist": has_info_plist,
                "has_privacy_manifest": has_privacy_manifest,
                "name": comp_name,
                "type": parent_dir,
            }
            val_str = canonical_json_str(comp_data)
            loc = f"{comp_prefix}"
            source_path = f"{view.scope_prefix}/{comp_prefix}"

            obs_id = generate_observation_id(
                ctx.artifact_sha256, self.name, self.version, "embedded_component", loc, source_path
            )
            out.observations.append(
                Observation(
                    id=obs_id,
                    kind="embedded_component",
                    locator=loc,
                    value=val_str,
                    source_path=source_path,
                    extractor=self.name,
                    extractor_version=self.version,
                )
            )

        return out
