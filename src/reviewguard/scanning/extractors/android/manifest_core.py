"""Android manifest core metadata extractor."""

from reviewguard.domain.errors import ManifestUnreadableError
from reviewguard.domain.models import CoverageGap, Observation
from reviewguard.scanning.axml.decoder import AxmlNode, parse_axml
from reviewguard.scanning.extractors.base import ExtractContext, ExtractOutput
from reviewguard.scanning.observations.ids import generate_observation_id
from reviewguard.scanning.views.base import ArchiveView


class ApkManifestCoreExtractor:
    name: str = "apk_manifest_core"
    version: str = "1.0.0"
    platforms = frozenset(["android"])

    def run(self, view: ArchiveView, ctx: ExtractContext) -> ExtractOutput:
        out = ExtractOutput()
        manifest_data, gap = view.read_bytes("AndroidManifest.xml")
        if gap or manifest_data is None:
            if gap:
                out.coverage_gaps.append(CoverageGap(locator="AndroidManifest.xml", reason=gap))
            return out

        try:
            root, parse_gaps = parse_axml(manifest_data, ctx.limits)
        except ManifestUnreadableError:
            raise
        except Exception as e:
            raise ManifestUnreadableError(f"Failed to decode binary manifest: {e}")

        for loc, r in parse_gaps:
            out.coverage_gaps.append(CoverageGap(locator=loc, reason=r))

        source_path = "AndroidManifest.xml"

        # 1. Package name, versionCode, versionName from root <manifest>
        pkg = root.attributes.get("package")
        if pkg is not None:
            loc = "AndroidManifest.xml#manifest@package"
            obs_id = generate_observation_id(ctx.artifact_sha256, self.name, self.version, "package", loc, source_path)
            out.observations.append(Observation(id=obs_id, kind="package", locator=loc, value=str(pkg), source_path=source_path, extractor=self.name, extractor_version=self.version))

        vc = root.attributes.get("android:versionCode") or root.attributes.get("versionCode")
        if vc is not None:
            loc = "AndroidManifest.xml#manifest@android:versionCode"
            obs_id = generate_observation_id(ctx.artifact_sha256, self.name, self.version, "versionCode", loc, source_path)
            out.observations.append(Observation(id=obs_id, kind="versionCode", locator=loc, value=vc, source_path=source_path, extractor=self.name, extractor_version=self.version))

        vn = root.attributes.get("android:versionName") or root.attributes.get("versionName")
        if vn is not None:
            loc = "AndroidManifest.xml#manifest@android:versionName"
            obs_id = generate_observation_id(ctx.artifact_sha256, self.name, self.version, "versionName", loc, source_path)
            out.observations.append(Observation(id=obs_id, kind="versionName", locator=loc, value=str(vn), source_path=source_path, extractor=self.name, extractor_version=self.version))

        # 2. uses-sdk elements
        for child in root.children:
            if child.name == "uses-sdk":
                min_sdk = child.attributes.get("android:minSdkVersion")
                if min_sdk is not None:
                    loc = "AndroidManifest.xml#manifest/uses-sdk@android:minSdkVersion"
                    obs_id = generate_observation_id(ctx.artifact_sha256, self.name, self.version, "minSdkVersion", loc, source_path)
                    out.observations.append(Observation(id=obs_id, kind="minSdkVersion", locator=loc, value=min_sdk, source_path=source_path, extractor=self.name, extractor_version=self.version))

                target_sdk = child.attributes.get("android:targetSdkVersion")
                if target_sdk is not None:
                    loc = "AndroidManifest.xml#manifest/uses-sdk@android:targetSdkVersion"
                    obs_id = generate_observation_id(ctx.artifact_sha256, self.name, self.version, "targetSdkVersion", loc, source_path)
                    out.observations.append(Observation(id=obs_id, kind="targetSdkVersion", locator=loc, value=target_sdk, source_path=source_path, extractor=self.name, extractor_version=self.version))

            elif child.name == "application":
                # application core attributes
                app_attrs = [
                    ("android:debuggable", "debuggable"),
                    ("android:allowBackup", "allowBackup"),
                    ("android:usesCleartextTraffic", "usesCleartextTraffic"),
                    ("android:networkSecurityConfig", "networkSecurityConfig"),
                ]
                for attr_key, kind_name in app_attrs:
                    val = child.attributes.get(attr_key)
                    if val is not None:
                        loc = f"AndroidManifest.xml#application@{attr_key}"
                        obs_id = generate_observation_id(ctx.artifact_sha256, self.name, self.version, kind_name, loc, source_path)
                        out.observations.append(Observation(id=obs_id, kind=kind_name, locator=loc, value=val, source_path=source_path, extractor=self.name, extractor_version=self.version))

        return out
