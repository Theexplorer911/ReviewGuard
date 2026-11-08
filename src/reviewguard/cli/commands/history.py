"""Implementation of 'reviewguard history' command."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from reviewguard.persistence.models import HistoryFilter
from reviewguard.persistence.repository import SQLiteRepository

console = Console()
err_console = Console(stderr=True)


def history_command(
    platform: Optional[str] = typer.Option(
        None,
        "--platform",
        "-p",
        help="Filter scan history by platform: ios | android.",
    ),
    artifact_sha: Optional[str] = typer.Option(
        None,
        "--artifact-sha",
        "-s",
        help="Filter scan history by full or prefix SHA-256 hash.",
    ),
    limit: int = typer.Option(
        20,
        "--limit",
        "-l",
        help="Maximum number of historical records to display (default: 20).",
    ),
    db: Optional[Path] = typer.Option(
        None,
        "--db",
        help="Path to custom SQLite database file.",
    ),
) -> None:
    """List historical mobile compliance scans and stored Compliance Reports."""
    try:
        repo = SQLiteRepository(db=db)
    except Exception as exc:
        err_console.print(f"[bold red]Database Connection Error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    filt = HistoryFilter(
        platform=platform.lower() if platform in ("ios", "android") else None,  # type: ignore[arg-type]
        artifact_sha256=artifact_sha,
        limit=limit,
    )

    reports = repo.list_reports(filt)
    if not reports:
        console.print("[yellow]No compliance scan history found.[/yellow]")
        console.print("[dim]Run 'reviewguard scan <artifact>' to perform and save your first scan.[/dim]")
        raise typer.Exit(code=0)

    table = Table(
        title="ReviewGuard Compliance Scan History",
        title_style="bold cyan",
        header_style="bold magenta",
        show_lines=True,
    )
    table.add_column("Report ID", style="cyan", no_wrap=True)
    table.add_column("Generated At (UTC)", style="dim")
    table.add_column("Platform", style="blue")
    table.add_column("Artifact", style="bold")
    table.add_column("Status", justify="center")
    table.add_column("Confirmed", justify="right", style="red")
    table.add_column("Total Findings", justify="right")
    table.add_column("Integrity", justify="center", style="green")

    for rep in reports:
        status_color = "green" if rep.status == "COMPLETED" else "yellow"
        status_text = f"[{status_color}]{rep.status}[/{status_color}]"
        integrity_text = f"[dim]{rep.integrity_hash[:8]}[/dim]" if rep.integrity_hash else "—"

        table.add_row(
            rep.report_id,
            rep.generated_at[:19].replace("T", " "),
            rep.platform.upper(),
            rep.artifact_name,
            status_text,
            str(rep.confirmed_findings),
            str(rep.total_findings),
            integrity_text,
        )

    console.print(table)
    console.print(
        f"\n[dim]Showing {len(reports)} record(s). "
        "Use 'reviewguard diff <base_id> <candidate_id>' to compare any two historical reports.[/dim]"
    )
    repo.close()

