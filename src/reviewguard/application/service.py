"""Application service orchestrating ReviewGuard compliance analysis."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Literal

from reviewguard.application.bridge import enrich_scan_with_external_evidence
from reviewguard.application.errors import (
    ArtifactNotFoundError,
    ArtifactProcessingError,
    IntegrityVerificationError,
    PolicyEvaluationError,
)
from reviewguard.application.models import (
    ExportedFile,
    OutputFormat,
    ScanRequest,
    ScanResponse,
)
from reviewguard.domain.errors import FatalScanError
from reviewguard.domain.models import ScanOptions, ScanResult
from reviewguard.findings.engine import synthesize_findings
from reviewguard.persistence.repository import SQLiteRepository
from reviewguard.policy.engine import evaluate
from reviewguard.policy.loader import load_bundle
from reviewguard.reporting.assembler import assemble_compliance_report
from reviewguard.reporting.exporters.html_exporter import export_html
from reviewguard.reporting.exporters.image_exporter import export_image_card_svg
from reviewguard.reporting.exporters.json_exporter import export_json
from reviewguard.reporting.exporters.markdown_exporter import export_markdown
from reviewguard.reporting.exporters.terminal_exporter import export_terminal
from reviewguard.reporting.serialization import verify_report_integrity
from reviewguard.scanning.intake.typing import detect_artifact_type
from reviewguard.scanning.service import scan
from reviewguard.scanning.worker.protocol import EXIT_CODE_MAP

logger = logging.getLogger(__name__)


class ScanApplicationService:
    """Primary application service coordinating the compliance scanning lifecycle."""

    def __init__(
        self,
        default_policy_bundle_dir: Path | None = None,
        repository: SQLiteRepository | None = None,
    ) -> None:
        self.default_bundle_dir = default_policy_bundle_dir
        self.repository = repository

    def resolve_platform(
        self,
        artifact_path: Path,
        platform_hint: Literal["ios", "android"] | None = None,
    ) -> Literal["ios", "android"]:
        """Determine platform from explicit hint, file extension, or archive structure."""
        if platform_hint in ("ios", "android"):
            return platform_hint

        suffix = artifact_path.suffix.lower()
        if suffix == ".ipa":
            return "ios"
        if suffix == ".apk":
            return "android"

        # Suffix not definitive; inspect archive structure
        try:
            with open(artifact_path, "rb") as f:
                detected_kind = detect_artifact_type(f, filename=artifact_path.name)
                if detected_kind == "ipa":
                    return "ios"
                if detected_kind == "apk":
                    return "android"
        except Exception as exc:
            raise ArtifactProcessingError(
                code="E_UNSUPPORTED_TYPE",
                detail=f"Unable to determine mobile platform for {artifact_path.name}: {exc}",
                exit_code=12,
            ) from exc

        raise ArtifactProcessingError(
            code="E_UNSUPPORTED_TYPE",
            detail=f"Unsupported artifact type: {artifact_path.name}",
            exit_code=12,
        )

    def run_scan(self, request: ScanRequest) -> ScanResponse:
        """Execute the end-to-end compliance scanning and reporting pipeline."""
        if not request.artifact_path.exists():
            raise ArtifactNotFoundError(f"Artifact file not found: {request.artifact_path}")

        # 1. Resolve target platform
        platform = self.resolve_platform(request.artifact_path, request.platform)
        scan_options = ScanOptions(platform=platform, limits=request.limits)

        # 2. Execute safe sandboxed scanner
        try:
            scan_result: ScanResult = scan(
                handle=request.artifact_path,
                options=scan_options,
                original_filename=request.artifact_path.name,
            )
        except FatalScanError as exc:
            exit_code = EXIT_CODE_MAP.get(exc.code, 14)
            raise ArtifactProcessingError(
                code=exc.code,
                detail=exc.detail,
                exit_code=exit_code,
            ) from exc
        except Exception as exc:
            raise ArtifactProcessingError(
                code="E_SCANNER_FAILURE",
                detail=str(exc),
                exit_code=14,
            ) from exc

        # 3. Enrich with external evidence (Google Play Data Safety CSV, etc.)
        scan_result = enrich_scan_with_external_evidence(
            scan_result=scan_result,
            play_data_safety_csv_path=request.play_data_safety_csv_path,
        )

        # 4. Load policy bundle
        bundle_dir = request.policy_bundle_dir or self.default_bundle_dir
        try:
            bundle = load_bundle(policies_dir=bundle_dir)
        except Exception as exc:
            raise PolicyEvaluationError(
                code="E_POLICY_BUNDLE_INVALID",
                detail=f"Failed to load policy bundle: {exc}",
                exit_code=3,
            ) from exc

        # 5. Evaluate declarative policies
        eval_results = evaluate(scan_result=scan_result, bundle=bundle)

        # 6. Synthesize findings
        findings_result = synthesize_findings(
            scan_result=scan_result,
            bundle=bundle,
            evaluation_results=eval_results,
        )

        # 7. Assemble canonical compliance report
        report = assemble_compliance_report(
            scan_result=scan_result,
            findings_result=findings_result,
            bundle=bundle,
            scan_id=request.scan_id,
            report_id=request.report_id,
            generated_at=request.generated_at,
            artifact_name=request.artifact_path.name,
        )

        # 8. Cryptographic integrity verification
        if not verify_report_integrity(report):
            raise IntegrityVerificationError(
                f"Tamper-evident payload integrity check failed for report {report.metadata.report_id}"
            )

        # 9. Handle requested export formats
        terminal_output: str | None = None
        exported_files: list[ExportedFile] = []
        out_dir = request.output_dir or request.artifact_path.parent
        stem = request.artifact_path.stem

        for fmt in request.output_formats:
            if fmt == OutputFormat.TERMINAL:
                terminal_output = export_terminal(report)
            elif fmt == OutputFormat.JSON:
                out_path = out_dir / f"{stem}_compliance_report.json"
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(export_json(report, indent=2), encoding="utf-8")
                exported_files.append(
                    ExportedFile(format=fmt, path=out_path, size_bytes=out_path.stat().st_size)
                )
            elif fmt == OutputFormat.MARKDOWN:
                out_path = out_dir / f"{stem}_compliance_report.md"
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(export_markdown(report), encoding="utf-8")
                exported_files.append(
                    ExportedFile(format=fmt, path=out_path, size_bytes=out_path.stat().st_size)
                )
            elif fmt == OutputFormat.HTML:
                out_path = out_dir / f"{stem}_compliance_report.html"
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(export_html(report), encoding="utf-8")
                exported_files.append(
                    ExportedFile(format=fmt, path=out_path, size_bytes=out_path.stat().st_size)
                )
            elif fmt == OutputFormat.BADGE:
                out_path = out_dir / f"{stem}_compliance_badge.svg"
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(export_image_card_svg(report), encoding="utf-8")
                exported_files.append(
                    ExportedFile(format=fmt, path=out_path, size_bytes=out_path.stat().st_size)
                )

        # 10. Persist scan and report if requested or repository configured
        persisted_report_id: str | None = None
        persisted_scan_id: str | None = None

        repo = self.repository
        if request.persist and repo is None:
            repo = SQLiteRepository(db=request.db_path)

        if repo is not None and (request.persist or self.repository is not None):
            persisted_scan_id = repo.save_scan(
                scan_result=scan_result,
                artifact_name=request.artifact_path.name,
                scan_id=report.metadata.scan_id,
            )
            persisted_report_id = repo.save_report(report)

        # 11. Determine exit code
        exit_code = 0
        if request.fail_on_confirmed and report.summary.confirmed_findings > 0:
            exit_code = 1

        return ScanResponse(
            success=True,
            report=report,
            exit_code=exit_code,
            exported_files=tuple(exported_files),
            terminal_output=terminal_output,
            persisted_report_id=persisted_report_id,
            persisted_scan_id=persisted_scan_id,
        )

