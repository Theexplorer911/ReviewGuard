"""Implementation of 'reviewguard eval' command."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from reviewguard.evaluation import (
    compare_to_baseline,
    format_baseline_comparison,
    format_evaluation_report,
    load_dataset,
    run_evaluation,
)
from reviewguard.evaluation.models import EvaluationReport
from reviewguard.policy.loader import load_bundle

console = Console()
err_console = Console(stderr=True)

_DEFAULT_DATASETS = [
    Path("evaluation/datasets/ios_privacy_v1.yaml"),
    Path("evaluation/datasets/android_privacy_v1.yaml"),
]


def eval_command(
    dataset_path: Optional[Path] = typer.Option(
        None,
        "--dataset",
        "-d",
        help="Path to evaluation dataset YAML file.",
    ),
    platform_filter: Optional[str] = typer.Option(
        None,
        "--platform",
        "-p",
        help="Filter evaluation cases by platform: ios | android.",
    ),
    case_id: Optional[str] = typer.Option(
        None,
        "--case",
        "-c",
        help="Run evaluation against a single evaluation case ID.",
    ),
    compare_baseline: Optional[Path] = typer.Option(
        None,
        "--compare",
        "-b",
        help="Path to baseline metrics JSON file for regression comparison.",
    ),
    as_json: bool = typer.Option(
        False,
        "--json",
        help="Output evaluation results as JSON.",
    ),
) -> None:
    """Run offline ground-truth evaluation harness and calculate precision, recall, and F1."""
    # 1. Resolve dataset files to load
    target_paths: list[Path] = []
    if dataset_path:
        if not dataset_path.exists():
            err_console.print(f"[bold red]Dataset file not found:[/bold red] {dataset_path}")
            raise typer.Exit(code=2)
        target_paths.append(dataset_path)
    else:
        for p in _DEFAULT_DATASETS:
            if p.exists():
                target_paths.append(p)

    if not target_paths:
        err_console.print("[bold red]No evaluation datasets found.[/bold red] Please specify --dataset <path.yaml>.")
        raise typer.Exit(code=2)

    # 2. Load cases
    all_cases = []
    for dp in target_paths:
        try:
            cases = load_dataset(dp)
            all_cases.extend(cases)
        except Exception as exc:
            err_console.print(f"[bold red]Failed to load dataset '{dp}':[/bold red] {exc}")
            raise typer.Exit(code=2) from exc

    # 3. Filter cases
    if platform_filter:
        p_clean = platform_filter.lower().strip()
        all_cases = [c for c in all_cases if c.platform.lower() == p_clean]

    if case_id:
        all_cases = [c for c in all_cases if c.case_id == case_id]

    if not all_cases:
        err_console.print("[bold yellow]No evaluation cases matched the specified criteria.[/bold yellow]")
        raise typer.Exit(code=0)

    # 4. Load policy bundle
    try:
        bundle = load_bundle()
    except Exception as exc:
        err_console.print(f"[bold red]Failed to load policy bundle:[/bold red] {exc}")
        raise typer.Exit(code=3) from exc

    # 5. Run evaluation suite
    suite_label = f"eval-{platform_filter}" if platform_filter else "evaluation-suite"
    eval_report = run_evaluation(
        cases=all_cases,
        bundle=bundle,
        suite_name=suite_label,
        fixtures_root=Path.cwd(),
    )

    # 6. Optional baseline comparison
    comparison = None
    if compare_baseline:
        if not compare_baseline.exists():
            err_console.print(f"[bold red]Baseline file not found:[/bold red] {compare_baseline}")
            raise typer.Exit(code=2)
        try:
            baseline = EvaluationReport.model_validate_json(compare_baseline.read_text(encoding="utf-8"))
            comparison = compare_to_baseline(baseline, eval_report)
        except Exception as exc:
            err_console.print(f"[bold red]Failed to compare against baseline:[/bold red] {exc}")
            raise typer.Exit(code=2) from exc

    # 7. Render output
    if as_json:
        out_dict = eval_report.model_dump()
        if comparison:
            out_dict["baseline_comparison"] = comparison.model_dump()
        typer.echo(json.dumps(out_dict, indent=2))
    else:
        console.print(format_evaluation_report(eval_report))
        if comparison:
            console.print("\n" + format_baseline_comparison(comparison))

    # 8. Exit code (0 if all passed, 1 if any case failed or regression occurred)
    exit_code = 0
    if eval_report.metrics.failed_cases > 0:
        exit_code = 1
    if comparison and not comparison.passed_gate:
        exit_code = 1

    raise typer.Exit(code=exit_code)
