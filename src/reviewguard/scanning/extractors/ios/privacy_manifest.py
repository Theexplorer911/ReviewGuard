"""iOS PrivacyInfo.xcprivacy manifest extractor."""

from reviewguard.domain.canonical import canonical_json_str
from reviewguard.domain.models import CoverageGap, Observation
from reviewguard.scanning.extractors.base import ExtractContext, ExtractOutput
from reviewguard.scanning.observations.ids import generate_observation_id
from reviewguard.scanning.observations.truncation import truncate_value
from reviewguard.scanning.plist.safe_plist import parse_safe_plist
from reviewguard.scanning.views.base import ArchiveView


class IosPrivacyManifestExtractor:
    name: str = "ios_privacy_manifest"
    version: str = "1.0.0"
    platforms = frozenset(["ios"])

    TARGET_KEYS = [
        "NSPrivacyTracking",
        "NSPrivacyTrackingDomains",
        "NSPrivacyCollectedDataTypes",
        "NSPrivacyAccessedAPITypes",
    ]

    def run(self, view: ArchiveView, ctx: ExtractContext) -> ExtractOutput:
        out = ExtractOutput()
        manifest_rel_path = "PrivacyInfo.xcprivacy"
        source_path = f"{view.scope_prefix}/{manifest_rel_path}"

        if not view.exists(manifest_rel_path):
            return out

        data, gap = view.read_bytes(manifest_rel_path)
        if gap or data is None:
            if gap:
                out.coverage_gaps.append(CoverageGap(locator=manifest_rel_path, reason=gap))
            return out

        parsed, plist_gap = parse_safe_plist(data, max_depth=ctx.limits.max_plist_depth)
        if plist_gap:
            out.coverage_gaps.append(CoverageGap(locator=manifest_rel_path, reason=plist_gap))
            return out

        if not isinstance(parsed, dict):
            return out

        for key in self.TARGET_KEYS:
            if key in parsed:
                raw_val = parsed[key]
                if isinstance(raw_val, (dict, list)):
                    str_val = canonical_json_str(raw_val)
                elif isinstance(raw_val, (int, bool)):
                    str_val = raw_val
                elif raw_val is None:
                    str_val = None
                else:
                    str_val = str(raw_val)

                val, was_trunc = truncate_value(
                    str_val, max_bytes=ctx.limits.max_observation_value_bytes
                )
                loc = f"{manifest_rel_path}#{key}"
                obs_id = generate_observation_id(
                    ctx.artifact_sha256, self.name, self.version, key, loc, source_path
                )
                out.observations.append(
                    Observation(
                        id=obs_id,
                        kind=key,
                        locator=loc,
                        value=val,
                        value_truncated=was_trunc,
                        source_path=source_path,
                        extractor=self.name,
                        extractor_version=self.version,
                    )
                )

        return out
