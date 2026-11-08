"""External evidence bridge for ReviewGuard Application layer.

Bridges user-provided external compliance records (e.g., Google Play Console
Data Safety CSV exports) into deterministic ScanResult observations or coverage gaps.
"""

from __future__ import annotations

import logging
from pathlib import Path

from reviewguard.domain.gaps import EXTERNAL_EVIDENCE_MISSING, PARSE_ERROR
from reviewguard.domain.models import CoverageGap, Observation, ScanResult
from reviewguard.evidence.errors import SchemaValidationError
from reviewguard.evidence.models import AppIdentity
from reviewguard.integrations.google_play.data_safety.importer import PlayDataSafetyImporter
from reviewguard.scanning.observations.ids import generate_observation_id

logger = logging.getLogger(__name__)

_IMPORTER_NAME = "play_data_safety_importer"
_IMPORTER_VERSION = "1.0.0"
_DATA_SAFETY_LOCATOR = "data_safety_declaration"
_DATA_SAFETY_OBS_KIND = "data_safety_section_present"


def enrich_scan_with_external_evidence(
    scan_result: ScanResult,
    play_data_safety_csv_path: Path | str | None = None,
) -> ScanResult:
    """Ingest external compliance evidence and inject deterministic observations into ScanResult.

    Semantics:
    1. If artifact is not an APK (e.g. iOS IPA), returns scan_result unchanged.
    2. If artifact is an APK and play_data_safety_csv_path is None:
       Injects CoverageGap(locator="data_safety_declaration", reason="external_evidence_missing").
    3. If play_data_safety_csv_path is provided:
       a. Resolves application package name from existing observations.
       b. Ingests and validates the Google Play Data Safety CSV.
       c. If valid & complete: emits Observation(kind="data_safety_section_present", value=True).
       d. If valid but incomplete: emits Observation(kind="data_safety_section_present", value=False).
       e. If malformed/unparseable/missing file: emits CoverageGap(locator="data_safety_declaration", reason="parse_error").

    Maintains immutability and canonical sorting of ScanResult tuples.
    """
    if scan_result.artifact_kind != "apk":
        return scan_result

    if play_data_safety_csv_path is None:
        # Branch D: APK scanned without providing external Data Safety evidence
        gap = CoverageGap(locator=_DATA_SAFETY_LOCATOR, reason=EXTERNAL_EVIDENCE_MISSING)
        all_gaps = tuple(
            sorted(
                scan_result.coverage_gaps + (gap,),
                key=lambda g: (g.locator, g.reason),
            )
        )
        return scan_result.model_copy(update={"coverage_gaps": all_gaps})

    csv_path = Path(play_data_safety_csv_path)
    if not csv_path.exists() or not csv_path.is_file():
        gap = CoverageGap(locator=_DATA_SAFETY_LOCATOR, reason=PARSE_ERROR)
        all_gaps = tuple(
            sorted(
                scan_result.coverage_gaps + (gap,),
                key=lambda g: (g.locator, g.reason),
            )
        )
        return scan_result.model_copy(update={"coverage_gaps": all_gaps})

    # Resolve package name from Android core manifest observations
    package_name = "unknown_package"
    for obs in scan_result.observations:
        if obs.kind == "package" and obs.value:
            package_name = str(obs.value)
            break

    importer = PlayDataSafetyImporter()
    app_id = AppIdentity(package_name=package_name)

    try:
        record = importer.import_from_file(csv_path, app_id)
        is_complete = record.completeness == "COMPLETE"

        obs_id = generate_observation_id(
            artifact_sha256=scan_result.artifact_sha256,
            extractor=_IMPORTER_NAME,
            extractor_version=_IMPORTER_VERSION,
            kind=_DATA_SAFETY_OBS_KIND,
            locator=_DATA_SAFETY_LOCATOR,
            source_path=csv_path.name,
        )

        new_obs = Observation(
            id=obs_id,
            kind=_DATA_SAFETY_OBS_KIND,
            locator=_DATA_SAFETY_LOCATOR,
            value=is_complete,
            source_path=csv_path.name,
            extractor=_IMPORTER_NAME,
            extractor_version=_IMPORTER_VERSION,
        )

        all_observations = tuple(
            sorted(
                scan_result.observations + (new_obs,),
                key=lambda o: (o.source_path, o.kind, o.locator, o.id),
            )
        )
        return scan_result.model_copy(update={"observations": all_observations})

    except (SchemaValidationError, Exception) as exc:
        logger.warning("Failed to parse external Google Play Data Safety CSV: %s", exc)
        gap = CoverageGap(locator=_DATA_SAFETY_LOCATOR, reason=PARSE_ERROR)
        all_gaps = tuple(
            sorted(
                scan_result.coverage_gaps + (gap,),
                key=lambda g: (g.locator, g.reason),
            )
        )
        return scan_result.model_copy(update={"coverage_gaps": all_gaps})
