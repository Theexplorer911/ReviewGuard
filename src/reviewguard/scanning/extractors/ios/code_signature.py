"""iOS code signature presence and fixed gaps extractor."""

from reviewguard.domain.gaps import ENTITLEMENTS_DECODING_DEFERRED, MACHO_PARSING_DEFERRED
from reviewguard.domain.models import CoverageGap, Observation
from reviewguard.scanning.extractors.base import ExtractContext, ExtractOutput
from reviewguard.scanning.observations.ids import generate_observation_id
from reviewguard.scanning.views.base import ArchiveView


class IosCodeSignaturePresenceExtractor:
    name: str = "ios_code_signature_presence"
    version: str = "1.0.0"
    platforms = frozenset(["ios"])

    def run(self, view: ArchiveView, ctx: ExtractContext) -> ExtractOutput:
        out = ExtractOutput()
        scope = view.scope_prefix

        # Check for _CodeSignature directory or presence
        has_code_signature = any(e.startswith("_CodeSignature/") for e in view.list_dir())
        has_provision = view.exists("embedded.mobileprovision")

        loc_sig = "_CodeSignature"
        obs_id_sig = generate_observation_id(
            ctx.artifact_sha256, self.name, self.version, "code_signature_presence", loc_sig, f"{scope}/{loc_sig}"
        )
        out.observations.append(
            Observation(
                id=obs_id_sig,
                kind="code_signature_presence",
                locator=loc_sig,
                value=has_code_signature,
                source_path=f"{scope}/{loc_sig}",
                extractor=self.name,
                extractor_version=self.version,
            )
        )

        loc_prov = "embedded.mobileprovision"
        obs_id_prov = generate_observation_id(
            ctx.artifact_sha256, self.name, self.version, "mobileprovision_presence", loc_prov, f"{scope}/{loc_prov}"
        )
        out.observations.append(
            Observation(
                id=obs_id_prov,
                kind="mobileprovision_presence",
                locator=loc_prov,
                value=has_provision,
                source_path=f"{scope}/{loc_prov}",
                extractor=self.name,
                extractor_version=self.version,
            )
        )

        # Fixed gaps for every IPA scan as specified in Section 8.3:
        # Mach-O:<executable> with macho_parsing_deferred
        # embedded.mobileprovision#Entitlements with entitlements_decoding_deferred
        bundle_name = getattr(view, "bundle_name", "App.app")
        app_exec = bundle_name[:-4] if bundle_name.endswith(".app") else bundle_name
        out.coverage_gaps.append(
            CoverageGap(locator=f"Mach-O:{app_exec}", reason=MACHO_PARSING_DEFERRED)
        )
        out.coverage_gaps.append(
            CoverageGap(locator="embedded.mobileprovision#Entitlements", reason=ENTITLEMENTS_DECODING_DEFERRED)
        )

        return out
