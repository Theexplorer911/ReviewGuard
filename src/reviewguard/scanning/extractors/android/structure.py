"""Android APK structure extractor."""

from reviewguard.domain.gaps import (
    APK_SIGNATURE_UNVERIFIED,
    DEX_PARSING_DEFERRED,
    NATIVE_LIB_PARSING_DEFERRED,
    RESOURCES_PARSING_DEFERRED,
)
from reviewguard.domain.models import CoverageGap, Observation
from reviewguard.scanning.extractors.base import ExtractContext, ExtractOutput
from reviewguard.scanning.observations.ids import generate_observation_id
from reviewguard.scanning.views.base import ArchiveView


class ApkStructureExtractor:
    name: str = "apk_structure"
    version: str = "1.0.0"
    platforms = frozenset(["android"])

    def run(self, view: ArchiveView, ctx: ExtractContext) -> ExtractOutput:
        out = ExtractOutput()
        entries = view.list_dir()

        # 1. Total entry count
        loc_count = "apk#entry_count"
        obs_id_count = generate_observation_id(
            ctx.artifact_sha256, self.name, self.version, "entry_count", loc_count, ""
        )
        out.observations.append(
            Observation(
                id=obs_id_count,
                kind="entry_count",
                locator=loc_count,
                value=len(entries),
                source_path="",
                extractor=self.name,
                extractor_version=self.version,
            )
        )

        # 2. classes*.dex count
        dex_files = [e for e in entries if e.startswith("classes") and e.endswith(".dex")]
        loc_dex = "apk#dex_count"
        obs_id_dex = generate_observation_id(
            ctx.artifact_sha256, self.name, self.version, "dex_count", loc_dex, ""
        )
        out.observations.append(
            Observation(
                id=obs_id_dex,
                kind="dex_count",
                locator=loc_dex,
                value=len(dex_files),
                source_path="",
                extractor=self.name,
                extractor_version=self.version,
            )
        )

        # 3. native ABIs
        abis = set()
        for e in entries:
            parts = e.split("/")
            if len(parts) >= 2 and parts[0] == "lib":
                abis.add(parts[1])

        loc_abis = "apk#native_abis"
        obs_id_abis = generate_observation_id(
            ctx.artifact_sha256, self.name, self.version, "native_abis", loc_abis, ""
        )
        out.observations.append(
            Observation(
                id=obs_id_abis,
                kind="native_abis",
                locator=loc_abis,
                value=",".join(sorted(abis)) if abis else None,
                source_path="",
                extractor=self.name,
                extractor_version=self.version,
            )
        )

        # 4. META-INF presence
        has_meta_inf = any(e.startswith("META-INF/") for e in entries)
        loc_meta = "apk#meta_inf_present"
        obs_id_meta = generate_observation_id(
            ctx.artifact_sha256, self.name, self.version, "meta_inf_present", loc_meta, ""
        )
        out.observations.append(
            Observation(
                id=obs_id_meta,
                kind="meta_inf_present",
                locator=loc_meta,
                value=has_meta_inf,
                source_path="",
                extractor=self.name,
                extractor_version=self.version,
            )
        )

        # Fixed gaps for every APK scan as specified in Section 8.4:
        out.coverage_gaps.append(
            CoverageGap(locator="META-INF", reason=APK_SIGNATURE_UNVERIFIED)
        )
        out.coverage_gaps.append(
            CoverageGap(locator="classes.dex", reason=DEX_PARSING_DEFERRED)
        )
        out.coverage_gaps.append(
            CoverageGap(locator="resources.arsc", reason=RESOURCES_PARSING_DEFERRED)
        )
        out.coverage_gaps.append(
            CoverageGap(locator="lib", reason=NATIVE_LIB_PARSING_DEFERRED)
        )

        return out
