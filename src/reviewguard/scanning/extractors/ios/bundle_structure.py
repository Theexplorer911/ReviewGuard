"""iOS bundle structure extractor."""

from reviewguard.domain.models import Observation
from reviewguard.scanning.extractors.base import ExtractContext, ExtractOutput
from reviewguard.scanning.observations.ids import generate_observation_id
from reviewguard.scanning.views.base import ArchiveView


class IosBundleStructureExtractor:
    name: str = "ios_bundle_structure"
    version: str = "1.0.0"
    platforms = frozenset(["ios"])

    def run(self, view: ArchiveView, ctx: ExtractContext) -> ExtractOutput:
        out = ExtractOutput()
        bundle_name = getattr(view, "bundle_name", "App.app")
        app_entries = view.list_dir()

        # bundle_name observation
        loc_name = f"Payload/{bundle_name}"
        obs_id_name = generate_observation_id(
            ctx.artifact_sha256, self.name, self.version, "bundle_name", loc_name, loc_name
        )
        out.observations.append(
            Observation(
                id=obs_id_name,
                kind="bundle_name",
                locator=loc_name,
                value=bundle_name,
                source_path=loc_name,
                extractor=self.name,
                extractor_version=self.version,
            )
        )

        # app_entry_count observation
        loc_count = f"Payload/{bundle_name}#entry_count"
        obs_id_count = generate_observation_id(
            ctx.artifact_sha256, self.name, self.version, "app_entry_count", loc_count, loc_name
        )
        out.observations.append(
            Observation(
                id=obs_id_count,
                kind="app_entry_count",
                locator=loc_count,
                value=len(app_entries),
                source_path=loc_name,
                extractor=self.name,
                extractor_version=self.version,
            )
        )

        # Copy view diagnostics
        out.diagnostics.extend(view.get_diagnostics())
        return out
