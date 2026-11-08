"""Implementation of 'reviewguard version' command."""

from __future__ import annotations

import json
import platform
import sys
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel

from reviewguard.policy.loader import load_bundle
from reviewguard.version import scanner_version

console = Console()


def _get_sandbox_driver() -> str:
    current_os = sys.platform
    if current_os == "win32":
        return "Windows Job Objects + AppContainer"
    if current_os.startswith("linux"):
        return "Linux User Namespaces + Seccomp BPF"
    if current_os == "darwin":
        return "macOS sandbox-exec"
    return "Unsupported / Mock Sandbox"


def version_command(
    as_json: bool = typer.Option(
        False,
        "--json",
        help="Output version information as JSON.",
    ),
) -> None:
    """Display ReviewGuard scanner version, policy bundle, and sandbox driver details."""
    try:
        bundle = load_bundle()
        bundle_id = bundle.bundle_id
        bundle_ver = bundle.bundle_version
        rules_count = len(bundle.rules)
        catalogs_count = len(bundle.catalogs)
    except Exception:
        bundle_id = "unknown"
        bundle_ver = "unknown"
        rules_count = 0
        catalogs_count = 0

    sandbox_driver = _get_sandbox_driver()
    py_runtime = f"{platform.python_implementation()} {platform.python_version()}"
    os_arch = f"{platform.system()} {platform.release()} ({platform.machine()})"

    if as_json:
        data = {
            "scanner_version": scanner_version,
            "policy_bundle_id": bundle_id,
            "policy_bundle_version": bundle_ver,
            "loaded_rules": rules_count,
            "loaded_catalogs": catalogs_count,
            "sandbox_driver": sandbox_driver,
            "python_runtime": py_runtime,
            "os_environment": os_arch,
        }
        typer.echo(json.dumps(data, indent=2))
        return

    content = (
        f"[bold cyan]Scanner Core:[/bold cyan]       v{scanner_version}\n"
        f"[bold cyan]Policy Bundle:[/bold cyan]      {bundle_id} (v{bundle_ver})\n"
        f"[bold cyan]Active Rules:[/bold cyan]       {rules_count} rules across {catalogs_count} catalogs\n"
        f"[bold cyan]Sandbox Driver:[/bold cyan]     {sandbox_driver}\n"
        f"[bold cyan]Python Runtime:[/bold cyan]     {py_runtime}\n"
        f"[bold cyan]Host Platform:[/bold cyan]      {os_arch}"
    )
    console.print(Panel(content, title="[bold green]ReviewGuard Engine Provenance[/bold green]", expand=False))

