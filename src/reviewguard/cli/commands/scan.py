"""Implementation of 'reviewguard scan' command."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console

from reviewguard.application.errors import ApplicationError
from reviewguard.application.models import OutputFormat, ScanRequest
from reviewguard.application.service import ScanApplicationService
from reviewguard.domain.models import ScanLimits

console = Console()
err_console = Console(stderr=True)


def scan_command(
    artifact_path: Path = typer.Argument(
        ...,
        help="Path to iOS application package (.ipa) or Android application (.apk).",
        exists=False,  # Checked explicitly in ApplicationService with typed error mapping
    ),
    platform: Optional[str] = typer.Option(
        None,
        "--platform",
        "-p",
        help="Target mobile platform: ios | android (auto-detected if omitted).",
    ),
    formats: Optional[List[str]] = typer.Option(
        None,
        "--format",
        "-f",
        help="Report export format(s): terminal, json, markdown, html, badge. May be repeated.",
    ),
    output_dir: Optional[Path] = typer.Option(
        None,
        "--output-dir",
        "-o",
        help="Directory to write exported report files. Defaults to artifact directory.",
    ),
    play_data_safety: Optional[Path] = typer.Option(
        None,
        "--play-data-safety",
        "-d",
        help="Path to Google Play Console Data Safety export CSV file.",
    ),
    fail_on_confirmed: bool = typer.Option(
        False,
        "--fail-on-confirmed",
        help="Exit with code 1 if one or more CONFIRMED compliance findings are synthesized.",
    ),
    policy_bundle: Optional[Path] = typer.Option(
        None,
        "--policy-bundle",
        help="Path to custom policy bundle directory containing bundle.yaml.",
    ),
    max_input_mb: Optional[int] = typer.Option(
        None,
        "--max-input-mb",
        help="Override maximum allowed uncompressed archive size in MiB.",
    ),
    quiet: bool = typer.Option(
        False,
        "--quiet",
        "-q",
        help="Suppress terminal output and display only fatal errors.",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Display detailed diagnostic traces and coverage gaps.",
    ),
    save: bool = typer.Option(
        True,
        "--save/--no-save",
        help="Persist scan execution and Compliance Report to local SQLite history (default: True).",
    ),
    db: Optional[Path] = typer.Option(
        None,
        "--db",
        help="Path to custom SQLite database file for history storage.",
    ),
) -> None:
    """Execute deterministic compliance scan on a mobile application artifact."""
    # 1. Parse and validate output formats
    raw_formats = formats or ["terminal"]
    parsed_formats: list[OutputFormat] = []
    for fmt_entry in raw_formats:
        for single in fmt_entry.split(","):
            s_clean = single.strip().lower()
            if not s_clean:
                continue
            try:
                parsed_formats.append(OutputFormat(s_clean))
            except ValueError:
                err_console.print(
                    f"[bold red]Invalid output format '{single}'.[/bold red] "
                    f"Supported formats: {', '.join(f.value for f in OutputFormat)}"
                )
                raise typer.Exit(code=2)

    # 2. Build scan limits
    limits = ScanLimits()
    if max_input_mb is not None:
        if max_input_mb <= 0:
            err_console.print("[bold red]--max-input-mb must be a positive integer.[/bold red]")
            raise typer.Exit(code=2)
        limits = ScanLimits(max_input_bytes=max_input_mb * 1024 * 1024)

    # 3. Assemble structured ScanRequest
    try:
        request = ScanRequest(
            artifact_path=artifact_path,
            platform=platform.lower() if platform else None,  # type: ignore[arg-type]
            limits=limits,
            policy_bundle_dir=policy_bundle,
            play_data_safety_csv_path=play_data_safety,
            output_formats=tuple(parsed_formats),
            output_dir=output_dir,
            fail_on_confirmed=fail_on_confirmed,
            persist=save,
            db_path=db,
        )
    except ValueError as exc:
        err_console.print(f"[bold red]Input Validation Error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    # 4. Execute scan via application service
    service = ScanApplicationService()
    try:
        response = service.run_scan(request)
    except ApplicationError as exc:
        err_console.print(f"[bold red]Scan Error ({exc.code}):[/bold red] {exc.detail}")
        raise typer.Exit(code=exc.exit_code) from exc
    except Exception as exc:
        err_console.print(f"[bold red]Internal Error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    # 5. Output handling
    if not quiet and response.terminal_output:
        console.print(response.terminal_output)

    if not quiet and response.report.metadata.platform == "android" and not play_data_safety:
        console.print(
            "\n[dim yellow]Note: Google Play Data Safety declaration was not supplied. "
            "Pass --play-data-safety <file.csv> to evaluate PRIV-AND-001 definitively.[/dim yellow]"
        )

    if response.exported_files:
        if not quiet:
            console.print("\n[bold green]Exported Reports:[/bold green]")
            for exported in response.exported_files:
                console.print(f"  • [cyan]{exported.format.value.upper()}[/cyan]: {exported.path} ({exported.size_bytes} bytes)")

    if not quiet and response.persisted_report_id:
        console.print(f"\n[dim green]✓ Report saved to local history:[/dim green] [cyan]{response.persisted_report_id}[/cyan]")

    # 6. Exit code enforcement
    raise typer.Exit(code=response.exit_code)

