"""Implementation of 'reviewguard policies' command."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from reviewguard.policy.loader import load_bundle

console = Console()


def policies_command(
    platform_filter: Optional[str] = typer.Option(
        None,
        "--platform",
        "-p",
        help="Filter policy rules by platform (ios | android).",
    ),
    rule_id: Optional[str] = typer.Option(
        None,
        "--rule-id",
        "-r",
        help="Inspect detailed specification for a specific rule ID.",
    ),
    bundle_dir: Optional[Path] = typer.Option(
        None,
        "--bundle-dir",
        help="Path to custom policy bundle directory.",
    ),
    as_json: bool = typer.Option(
        False,
        "--json",
        help="Output policy rules as JSON.",
    ),
) -> None:
    """List or inspect declarative compliance rules and catalogs."""
    try:
        bundle = load_bundle(policies_dir=bundle_dir)
    except Exception as exc:
        console.print(f"[bold red]Failed to load policy bundle:[/bold red] {exc}", style="red")
        raise typer.Exit(code=3) from exc

    rules = list(bundle.rules)
    if platform_filter:
        p_clean = platform_filter.lower().strip()
        rules = [r for r in rules if p_clean in [p.lower() for p in r.platforms]]

    if rule_id:
        target = next((r for r in bundle.rules if r.rule_id == rule_id), None)
        if not target:
            console.print(f"[bold red]Rule '{rule_id}' not found in bundle '{bundle.bundle_id}'.[/bold red]")
            raise typer.Exit(code=2)

        if as_json:
            typer.echo(json.dumps(target.model_dump(), indent=2))
            return

        ref_str = (
            f"{target.policy_reference.authority} - {target.policy_reference.document} "
            f"({target.policy_reference.section})\nURL: {target.policy_reference.url}"
        )
        steps_str = "\n".join(f"  • {s}" for s in target.remediation.steps)
        info = (
            f"[bold]Rule ID:[/bold]       {target.rule_id} (v{target.rule_version})\n"
            f"[bold]Title:[/bold]         {target.title}\n"
            f"[bold]Platforms:[/bold]     {', '.join(target.platforms)}\n"
            f"[bold]Category:[/bold]      {target.category}\n"
            f"[bold]Severity:[/bold]      {target.severity}\n"
            f"[bold]Confidence:[/bold]    {target.confidence}\n"
            f"[bold]Evidence Req:[/bold]  {target.evidence_requirement}\n\n"
            f"[bold cyan]Policy Reference:[/bold cyan]\n{ref_str}\n\n"
            f"[bold cyan]Remediation Guidance:[/bold cyan]\n"
            f"{target.remediation.summary}\n{steps_str}"
        )
        console.print(Panel(info, title=f"[bold green]Policy Specification: {target.rule_id}[/bold green]", expand=False))
        return

    if as_json:
        out = [
            {
                "rule_id": r.rule_id,
                "version": r.rule_version,
                "title": r.title,
                "platforms": list(r.platforms),
                "category": r.category,
                "severity": r.severity,
                "confidence": r.confidence,
                "authority": r.policy_reference.authority,
            }
            for r in rules
        ]
        typer.echo(json.dumps(out, indent=2))
        return

    table = Table(title=f"ReviewGuard Active Policies ({bundle.bundle_id} v{bundle.bundle_version})")
    table.add_column("Rule ID", style="bold cyan")
    table.add_column("Platforms", style="magenta")
    table.add_column("Severity", style="bold")
    table.add_column("Category")
    table.add_column("Title")

    for r in rules:
        sev_style = "red" if r.severity in ("CRITICAL", "HIGH") else "yellow"
        table.add_row(
            r.rule_id,
            ", ".join(r.platforms),
            f"[{sev_style}]{r.severity}[/{sev_style}]",
            r.category,
            r.title,
        )

    console.print(table)

