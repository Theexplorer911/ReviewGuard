"""Implementation of 'reviewguard diff' command."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from reviewguard.persistence.errors import RecordNotFoundError
from reviewguard.persistence.repository import SQLiteRepository
from reviewguard.reporting.models import FindingDiffStatus

console = Console()
err_console = Console(stderr=True)


def diff_command(
    base_report_id: str = typer.Argument(
        ...,
        help="Historical / baseline Compliance Report ID.",
    ),
    candidate_report_id: str = typer.Argument(
        ...,
        help="Newer candidate Compliance Report ID.",
    ),
    db: Optional[Path] = typer.Option(
        None,
        "--db",
        help="Path to custom SQLite database file.",
    ),
) -> None:
    """Compare two historical Compliance Reports to inspect regressions, fixes, and mutations."""
    try:
        repo = SQLiteRepository(db=db)
    except Exception as exc:
        err_console.print(f"[bold red]Database Connection Error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    try:
        diff = repo.compare_and_save_diff(
            base_report_id=base_report_id,
            candidate_report_id=candidate_report_id,
        )
    except RecordNotFoundError as exc:
        err_console.print(f"[bold red]Report Not Found:[/bold red] {exc}")
        repo.close()
        raise typer.Exit(code=2) from exc
    except Exception as exc:
        err_console.print(f"[bold red]Diff Evaluation Error:[/bold red] {exc}")
        repo.close()
        raise typer.Exit(code=2) from exc

    # Render summary header panel
    summary_text = (
        f"[bold]Base Report:[/bold]      {diff.base_report_id}\n"
        f"[bold]Candidate Report:[/bold] {diff.candidate_report_id}\n"
        f"\n"
        f"  • [green]Resolved Fixes:[/green]   {diff.resolved_count}\n"
        f"  • [red]New Regressions:[/red]  {diff.new_count}\n"
        f"  • [yellow]Mutated Findings:[/yellow] {diff.mutated_count}\n"
        f"  • [cyan]Persistent Items:[/cyan] {diff.persistent_count}\n"
        f"\n"
        f"[dim]{diff.coverage_delta}[/dim]"
    )
    console.print(
        Panel(
            summary_text,
            title="[bold cyan]ReviewGuard Historical Compliance Diff[/bold cyan]",
            border_style="cyan",
        )
    )

    if not diff.finding_diffs:
        console.print("[green]Reports are identical; no finding deltas detected.[/green]")
        repo.close()
        return

    table = Table(
        title="Rule Finding Deltas",
        title_style="bold magenta",
        header_style="bold",
        show_lines=True,
    )
    table.add_column("Rule ID", style="bold", no_wrap=True)
    table.add_column("Status", justify="center")
    table.add_column("Severity (Base -> Cand)", justify="center")
    table.add_column("Details & Changes")

    status_styles = {
        FindingDiffStatus.RESOLVED: ("RESOLVED", "green"),
        FindingDiffStatus.NEW: ("NEW REGRESSION", "bold red"),
        FindingDiffStatus.MUTATED: ("MUTATED", "yellow"),
        FindingDiffStatus.PERSISTENT: ("PERSISTENT", "dim"),
    }

    for item in diff.finding_diffs:
        label, color = status_styles.get(item.diff_status, (item.diff_status.value, "white"))
        status_cell = f"[{color}]{label}[/{color}]"

        # Severity comparison
        base_sev = item.base_finding.severity if item.base_finding else "—"
        cand_sev = item.candidate_finding.severity if item.candidate_finding else "—"
        if base_sev != cand_sev and base_sev != "—" and cand_sev != "—":
            sev_cell = f"[dim]{base_sev}[/dim] -> [bold red]{cand_sev}[/bold red]"
        else:
            sev_cell = cand_sev if cand_sev != "—" else f"[dim]{base_sev}[/dim]"

        # Details
        changes_str = "; ".join(item.changes) if item.changes else "No status or severity change."

        table.add_row(
            item.rule_id,
            status_cell,
            sev_cell,
            changes_str,
        )

    console.print(table)
    repo.close()

