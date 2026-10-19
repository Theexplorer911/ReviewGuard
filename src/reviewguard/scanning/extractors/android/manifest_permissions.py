"""Android manifest permissions and features extractor."""

from reviewguard.domain.models import Observation
from reviewguard.scanning.axml.decoder import parse_axml
from reviewguard.scanning.extractors.base import ExtractContext, ExtractOutput
from reviewguard.scanning.observations.ids import generate_observation_id
from reviewguard.scanning.views.base import ArchiveView


class ApkManifestPermissionsExtractor:
    name: str = "apk_manifest_permissions"
    version: str = "1.0.0"
    platforms = frozenset(["android"])

    TARGET_ELEMENTS = {
        "uses-permission": "uses-permission",
        "uses-permission-sdk-23": "uses-permission-sdk-23",
        "permission": "permission_declaration",
        "uses-feature": "uses-feature",
    }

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

        for child in root.children:
            if child.name in self.TARGET_ELEMENTS:
                kind = self.TARGET_ELEMENTS[child.name]
                name_val = child.attributes.get("android:name") or child.attributes.get("name")
                if name_val:
                    loc = f"AndroidManifest.xml#manifest/{child.name}={name_val}"
                    obs_id = generate_observation_id(
                        ctx.artifact_sha256, self.name, self.version, kind, loc, source_path
                    )
                    out.observations.append(
                        Observation(
                            id=obs_id,
                            kind=kind,
                            locator=loc,
                            value=str(name_val),
                            source_path=source_path,
                            extractor=self.name,
                            extractor_version=self.version,
                        )
                    )

        return out
