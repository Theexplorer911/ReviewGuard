"""Pydantic boundary models for the ReviewGuard Application layer."""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator

from reviewguard.domain.models import DomainModel, ScanLimits
from reviewguard.reporting.models import ComplianceReport


class OutputFormat(str, Enum):
    """Supported export output formats."""

    TERMINAL = "terminal"
    JSON = "json"
    MARKDOWN = "markdown"
    HTML = "html"
    BADGE = "badge"


class ExportedFile(DomainModel):
    """Metadata describing a generated export file."""

    format: OutputFormat
    path: Path
    size_bytes: int


class ScanRequest(DomainModel):
    """Structured input request for executing a compliance scan.

    Enforces frozen, extra='forbid' validation at the system boundary.
    """

    artifact_path: Path
    platform: Literal["ios", "android"] | None = None
    limits: ScanLimits = Field(default_factory=ScanLimits)
    policy_bundle_dir: Path | None = None
    play_data_safety_csv_path: Path | None = None
    output_formats: tuple[OutputFormat, ...] = (OutputFormat.TERMINAL,)
    output_dir: Path | None = None
    fail_on_confirmed: bool = False
    scan_id: str | None = None
    report_id: str | None = None
    generated_at: str | None = None
    persist: bool = False
    db_path: Path | None = None

    @field_validator("artifact_path")
    @classmethod
    def validate_artifact_path(cls, v: Path) -> Path:
        resolved = Path(v).resolve()
        if not resolved.exists():
            raise ValueError(f"Artifact path does not exist: {v}")
        if not resolved.is_file():
            raise ValueError(f"Artifact path must be a file: {v}")
        return resolved

    @field_validator("policy_bundle_dir")
    @classmethod
    def validate_policy_bundle_dir(cls, v: Path | None) -> Path | None:
        if v is not None:
            resolved = Path(v).resolve()
            if not resolved.exists():
                raise ValueError(f"Policy bundle directory does not exist: {v}")
            if not resolved.is_dir():
                raise ValueError(f"Policy bundle path must be a directory: {v}")
            return resolved
        return v

    @field_validator("play_data_safety_csv_path")
    @classmethod
    def validate_play_data_safety_csv_path(cls, v: Path | None) -> Path | None:
        if v is not None:
            resolved = Path(v).resolve()
            if not resolved.exists():
                raise ValueError(f"Google Play Data Safety CSV file does not exist: {v}")
            if not resolved.is_file():
                raise ValueError(f"Google Play Data Safety CSV path must be a file: {v}")
            return resolved
        return v

    @field_validator("output_dir")
    @classmethod
    def validate_output_dir(cls, v: Path | None) -> Path | None:
        if v is not None:
            return Path(v).resolve()
        return v


class ScanResponse(DomainModel):
    """Structured outcome of an application scan execution."""

    success: bool
    report: ComplianceReport
    exit_code: int = 0
    exported_files: tuple[ExportedFile, ...] = ()
    terminal_output: str | None = None
    persisted_report_id: str | None = None
    persisted_scan_id: str | None = None
    error_message: str | None = None

