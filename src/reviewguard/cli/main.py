"""ReviewGuard CLI main application entry point."""

from __future__ import annotations

from typing import Optional

import typer

from reviewguard.cli.commands.diff import diff_command
from reviewguard.cli.commands.eval import eval_command
from reviewguard.cli.commands.history import history_command
from reviewguard.cli.commands.policies import policies_command
from reviewguard.cli.commands.scan import scan_command
from reviewguard.cli.commands.version import version_command
from reviewguard.version import scanner_version

app = typer.Typer(
    name="reviewguard",
    help="ReviewGuard: Deterministic, local-first mobile compliance analysis engine.",
    no_args_is_help=True,
    add_completion=False,
)


def version_callback(value: bool) -> None:
    if value:
        typer.echo(f"ReviewGuard scanner v{scanner_version}")
        raise typer.Exit()


@app.callback()
def main(
    version: Optional[bool] = typer.Option(
        None,
        "--version",
        "-V",
        help="Display ReviewGuard scanner version and exit.",
        callback=version_callback,
        is_eager=True,
    ),
) -> None:
    """Deterministic, local-first mobile application compliance verification."""
    pass


# Register subcommands
app.command(name="scan", help="Scan an iOS (.ipa) or Android (.apk) artifact for compliance issues.")(scan_command)
app.command(name="history", help="List historical compliance scans and stored Compliance Reports.")(history_command)
app.command(name="diff", help="Compare two historical Compliance Reports to inspect regressions and fixes.")(diff_command)
app.command(name="eval", help="Run offline ground-truth evaluation harness against test datasets.")(eval_command)
app.command(name="policies", help="List and inspect active declarative compliance rules and catalogs.")(policies_command)
app.command(name="version", help="Display scanner version, policy bundle, and sandbox driver details.")(version_command)


if __name__ == "__main__":
    app()

