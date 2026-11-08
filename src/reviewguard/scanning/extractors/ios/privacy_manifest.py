"""iOS PrivacyInfo.xcprivacy manifest extractor."""

from typing import Optional
from reviewguard.domain.canonical import canonical_json_str
from reviewguard.domain.gaps import PARSE_ERROR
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
        loc = manifest_rel_path

        manifest_exists = view.exists(manifest_rel_path)

        if not manifest_exists:
            # Check whether scope inspection is incomplete before concluding absence
            gap_reason: Optional[str] = None
            if hasattr(view, "get_entry_gap"):
                gap_reason = view.get_entry_gap(manifest_rel_path)
            elif hasattr(view, "reader") and hasattr(view.reader, "gaps"):
                for path, r in view.reader.gaps:
                    if path in (source_path, manifest_rel_path, view.scope_prefix):
                        gap_reason = r
                        break
            elif getattr(view, "is_scope_complete", True) is False:
                gap_reason = getattr(view, "scope_gap_reason", "scope_incomplete")

            if not gap_reason:
                _, read_gap = view.read_bytes(manifest_rel_path)
                if read_gap and read_gap != "not_found":
                    gap_reason = read_gap

            if gap_reason:
                # Scope inspection is incomplete: preserve the relevant coverage gap, do not fabricate absence
                out.coverage_gaps.append(CoverageGap(locator=loc, reason=gap_reason))
                return out

            # Manifest is absent and the relevant scope is complete: emit explicit False observation
            obs_id = generate_observation_id(
                ctx.artifact_sha256, self.name, self.version, "privacy_manifest_present", loc, source_path
            )
            out.observations.append(
                Observation(
                    id=obs_id,
                    kind="privacy_manifest_present",
                    locator=loc,
                    value=False,
                    source_path=source_path,
                    extractor=self.name,
                    extractor_version=self.version,
                )
            )
            return out

        # Manifest exists: emit explicit True observation
        obs_id_present = generate_observation_id(
            ctx.artifact_sha256, self.name, self.version, "privacy_manifest_present", loc, source_path
        )
        out.observations.append(
            Observation(
                id=obs_id_present,
                kind="privacy_manifest_present",
                locator=loc,
                value=True,
                source_path=source_path,
                extractor=self.name,
                extractor_version=self.version,
            )
        )

        data, gap = view.read_bytes(manifest_rel_path)
        if gap or data is None:
            if gap:
                out.coverage_gaps.append(CoverageGap(locator=loc, reason=gap))
            return out

        parsed, plist_gap = parse_safe_plist(data, max_depth=ctx.limits.max_plist_depth)
        if plist_gap:
            out.coverage_gaps.append(CoverageGap(locator=loc, reason=plist_gap))
            return out

        if not isinstance(parsed, dict):
            out.coverage_gaps.append(CoverageGap(locator=loc, reason=PARSE_ERROR))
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
                prop_loc = f"{manifest_rel_path}#{key}"
                obs_id = generate_observation_id(
                    ctx.artifact_sha256, self.name, self.version, key, prop_loc, source_path
                )
                out.observations.append(
                    Observation(
                        id=obs_id,
                        kind=key,
                        locator=prop_loc,
                        value=val,
                        value_truncated=was_trunc,
                        source_path=source_path,
                        extractor=self.name,
                        extractor_version=self.version,
                    )
                )

        return out
