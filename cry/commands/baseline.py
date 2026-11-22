"""CLI command for creating and managing baseline vulnerability snapshots."""

from __future__ import annotations

import time
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel

from cry import __version__
from cry.baseline import create_baseline
from cry.config import settings
from cry.exclusions import ExclusionStats
from cry.fingerprints import assign_fingerprints
from cry.scanners.config_audit import scan_configurations
from cry.scanners.dependencies import scan_dependencies
from cry.scanners.network import scan_network_code_patterns
from cry.scanners.sast import scan_directory as scan_sast
from cry.scanners.secrets import scan_directory as scan_secrets

baseline_app = typer.Typer(
    name="baseline",
    help="Manage baseline vulnerability snapshots (.cry-baseline.json).",
    no_args_is_help=True,
)

console = Console()


@baseline_app.command("create")
def baseline_create(
    target: str = typer.Argument(
        ".",
        help="Target directory or repository root to baseline.",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Custom destination for baseline JSON (defaults to <target>/.cry-baseline.json).",
    ),
    include_vendor: bool = typer.Option(
        False,
        "--include-vendor",
        help="Include third-party vendor directories.",
    ),
    include_tests_and_docs: bool = typer.Option(
        False,
        "--include-tests-and-docs",
        help="Include test and fixture files.",
    ),
) -> None:
    """Scan codebase and record all current findings into `.cry-baseline.json`."""
    target_path = Path(target).resolve()
    if not target_path.exists():
        console.print(f"[bold red]Error: Target path '{target}' does not exist.[/bold red]")
        raise typer.Exit(code=3)

    start_time = time.time()
    console.print(
        Panel.fit(
            f"[bold cyan]CRY Baseline Generator v{__version__}[/bold cyan]\n"
            f"Target: [yellow]{target_path}[/yellow]\n"
            f"Mode: [green]Deterministic Offline Scan[/green]",
            border_style="cyan",
        )
    )

    exclusion_stats = ExclusionStats()
    with console.status(
        "[bold cyan]Scanning for existing secrets & flaws to baseline...[/bold cyan]"
    ):
        secrets = scan_secrets(
            target_path,
            settings.MAX_FILE_SIZE_MB,
            include_vendor=include_vendor,
            stats=exclusion_stats,
            include_tests_and_docs=include_tests_and_docs,
        )
        sast = scan_sast(
            target_path,
            settings.MAX_FILE_SIZE_MB,
            include_vendor=include_vendor,
            stats=exclusion_stats,
            include_tests_and_docs=include_tests_and_docs,
        )
        sca = scan_dependencies(target_path)
        cfg = scan_configurations(target_path)
        net = scan_network_code_patterns(
            target_path,
            include_vendor=include_vendor,
            stats=exclusion_stats,
            include_tests_and_docs=include_tests_and_docs,
        )

    all_findings = secrets + sast + sca + cfg + net
    assign_fingerprints(all_findings, base_dir=target_path)

    saved_path = create_baseline(all_findings, target_path=target_path, output_file=output)
    duration = time.time() - start_time

    console.print(
        Panel(
            f"[bold green]✔ Baseline Snapshot Created Successfully![/bold green]\n\n"
            f"• [bold]Recorded Findings:[/bold] {len(all_findings)}\n"
            f"• [bold]Destination:[/bold]       [cyan]{saved_path}[/cyan]\n"
            f"• [bold]Scan Duration:[/bold]     {duration:.2f}s\n\n"
            f"[dim]Run subsequent scans with [bold]cry scan --baseline[/bold] to ignore these existing findings.[/dim]",
            border_style="green",
        )
    )
