"""CLI command for creating and managing baseline vulnerability snapshots."""

from __future__ import annotations

import time
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel

from cry import __version__
from cry.baseline import create_baseline, load_baseline, prune_baseline
from cry.config import settings
from cry.exclusions import ExclusionStats
from cry.fingerprints import assign_fingerprints
from cry.models import Finding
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


def _scan_findings_for_baseline(
    target_path: Path,
    include_vendor: bool,
    include_tests_and_docs: bool,
) -> list[Finding]:
    """Run all local static scanners deterministically and assign fingerprints."""
    exclusion_stats = ExclusionStats()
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
    return all_findings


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

    with console.status(
        "[bold cyan]Scanning for existing secrets & flaws to baseline...[/bold cyan]"
    ):
        all_findings = _scan_findings_for_baseline(
            target_path,
            include_vendor=include_vendor,
            include_tests_and_docs=include_tests_and_docs,
        )

    saved_path = create_baseline(all_findings, target_path=target_path, output_file=output)
    duration = time.time() - start_time

    console.print(
        Panel(
            f"[bold green]✔ Baseline Snapshot Created Successfully![/bold green]\n\n"
            f"• [bold]Recorded Findings:[/bold] {len(all_findings)}\n"
            f"• [bold]Destination:[/bold]       [cyan]{saved_path}[/cyan]\n"
            f"• [bold]Scan Duration:[/bold]     {duration:.2f}s\n\n"
            f"[dim]Run subsequent scans with [bold]cry scan --use-baseline[/bold] (or [bold]--baseline <file>[/bold]) to ignore these existing findings.[/dim]",
            border_style="green",
        )
    )


@baseline_app.command("update")
def baseline_update(
    target: str = typer.Argument(
        ".",
        help="Target directory or repository root to re-snapshot.",
    ),
    baseline_file: Path | None = typer.Option(
        None,
        "--baseline",
        "-b",
        "--output",
        "-o",
        help="Baseline JSON file path (defaults to <target>/.cry-baseline.json).",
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
    """Re-record all current findings into `.cry-baseline.json` (manual developer action; never automate in CI)."""
    target_path = Path(target).resolve()
    if not target_path.exists():
        console.print(f"[bold red]Error: Target path '{target}' does not exist.[/bold red]")
        raise typer.Exit(code=3)

    dest = baseline_file.resolve() if baseline_file else (target_path / ".cry-baseline.json")
    _, old_fps = load_baseline(dest)

    with console.status("[bold cyan]Re-scanning codebase to update baseline...[/bold cyan]"):
        all_findings = _scan_findings_for_baseline(
            target_path,
            include_vendor=include_vendor,
            include_tests_and_docs=include_tests_and_docs,
        )

    new_fps = {f.fingerprint for f in all_findings}
    added = len(new_fps - old_fps)
    removed = len(old_fps - new_fps)
    unchanged = len(new_fps & old_fps)

    saved_path = create_baseline(all_findings, target_path=target_path, output_file=dest)

    if added > 0:
        console.print(
            f"[bold yellow]⚠ Caution:[/bold yellow] Absorbed [yellow]{added}[/yellow] newly discovered finding(s) into {saved_path.name}. "
            f"Review [bold]git diff {saved_path.name}[/bold] carefully — never automate 'cry baseline update' in CI.",
            soft_wrap=True,
        )

    console.print(
        Panel(
            f"[bold green]✔ Baseline Snapshot Updated[/bold green]\n\n"
            f"• [bold]Added:[/bold]     +{added}\n"
            f"• [bold]Removed:[/bold]   -{removed}\n"
            f"• [bold]Unchanged:[/bold] {unchanged}\n"
            f"• [bold]Total:[/bold]     {len(all_findings)}\n"
            f"• [bold]File:[/bold]      [cyan]{saved_path}[/cyan]",
            border_style="green",
        )
    )


@baseline_app.command("prune")
def baseline_prune(
    target: str = typer.Argument(
        ".",
        help="Target directory or repository root to validate baseline against.",
    ),
    baseline_file: Path | None = typer.Option(
        None,
        "--baseline",
        "-b",
        help="Baseline JSON file path (defaults to <target>/.cry-baseline.json).",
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
    """Remove stale baseline entries for resolved issues without absorbing new findings."""
    target_path = Path(target).resolve()
    if not target_path.exists():
        console.print(f"[bold red]Error: Target path '{target}' does not exist.[/bold red]")
        raise typer.Exit(code=3)

    dest = baseline_file.resolve() if baseline_file else (target_path / ".cry-baseline.json")
    if not dest.is_file():
        console.print(
            f"[bold red]Error: Baseline file '{dest}' does not exist. Run 'cry baseline create' first.[/bold red]"
        )
        raise typer.Exit(code=3)

    with console.status(
        "[bold cyan]Scanning codebase to prune stale baseline entries...[/bold cyan]"
    ):
        all_findings = _scan_findings_for_baseline(
            target_path,
            include_vendor=include_vendor,
            include_tests_and_docs=include_tests_and_docs,
        )

    try:
        saved_path, pruned_count, retained_count = prune_baseline(
            all_findings, target_path=target_path, baseline_path=dest
        )
    except Exception as e:
        console.print(f"[bold red]Error pruning baseline:[/bold red] {e}")
        raise typer.Exit(code=3) from e

    console.print(
        Panel(
            f"[bold green]✔ Baseline Pruned Successfully[/bold green]\n\n"
            f"• [bold]Pruned stale entries:[/bold]   {pruned_count}\n"
            f"• [bold]Retained active entries:[/bold] {retained_count}\n"
            f"• [bold]File:[/bold]                   [cyan]{saved_path}[/cyan]\n\n"
            f"[dim]New findings are never added by 'cry baseline prune'.[/dim]",
            border_style="green",
        )
    )
