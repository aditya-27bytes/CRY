"""Scan execution, multi-engine orchestration, and triage reporting."""

from __future__ import annotations

import asyncio
import logging
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from rich.console import Console
from rich.panel import Panel

from cry import __version__
from cry.baseline import filter_baseline_findings
from cry.config import settings
from cry.exclusions import ExclusionStats
from cry.fingerprints import assign_fingerprints
from cry.models import Finding, TriagedFinding, TriageStatus, Verdict, VerdictReport
from cry.reporters.json_reporter import export_json_report
from cry.reporters.markdown import export_markdown_report
from cry.reporters.terminal import print_verdict_report
from cry.scanners.base import (
    count_distinct_error_files,
    file_error_scope,
    record_file_error,
)
from cry.scanners.config_audit import scan_configurations
from cry.scanners.dependencies import DependencyScanner, scan_dependencies
from cry.scanners.network import scan_network_code_patterns
from cry.scanners.sast import SASTScanner, detect_unscanned_languages
from cry.scanners.sast import scan_directory as scan_sast
from cry.scanners.secrets import SecretsScanner
from cry.scanners.secrets import scan_directory as scan_secrets
from cry.suppressions import apply_inline_suppressions
from cry.triage.engine import TriageEngine

logger = logging.getLogger(__name__)


def is_git_repository_url(url: str) -> bool:
    """Check if target string is a remote Git repository URL."""
    u = url.strip().lower()
    return (
        u.startswith(("git@", "git://"))
        or u.endswith(".git")
        or (
            u.startswith(("http://", "https://"))
            and any(domain in u for domain in ("github.com", "gitlab.com", "bitbucket.org"))
        )
    )


def is_http_url(url: str) -> bool:
    """Check if target string is an HTTP/HTTPS URL."""
    return url.strip().lower().startswith(("http://", "https://"))


class ExitCode:
    """Standardized process exit codes for CRY CLI execution.

    Exit code 1 is reserved strictly for FIX_FIRST with --fail-on warning.
    Exit code 3 covers tool, configuration, target-path, and unhandled internal errors.
    """

    SHIP = 0  # Clean scan or findings within threshold
    FIX_FIRST = 1  # Warnings present (reserved for --fail-on warning)
    DONT_SHIP = 2  # Blockers present (when fail_on in ('blocker', 'warning'))
    ERROR = 3  # Configuration, target path, tool, or unhandled internal error


def compute_exit_code(verdict: Verdict, fail_on: str = "blocker") -> int:
    """Compute process exit code based on report verdict and fail-on policy.

    Exit codes:
      0 = SHIP (or non-blocking result under active --fail-on threshold)
      1 = FIX_FIRST (reserved strictly for warnings present when --fail-on warning)
      2 = DONT_SHIP (blockers present when --fail-on blocker or warning)
      3 = Tool, configuration, or unhandled internal error
    """
    mode = (fail_on or "blocker").strip().lower()
    if mode == "never":
        return ExitCode.SHIP
    if verdict == Verdict.DONT_SHIP:
        return ExitCode.DONT_SHIP
    if verdict == Verdict.FIX_FIRST:
        if mode == "warning":
            return ExitCode.FIX_FIRST
        return ExitCode.SHIP
    return ExitCode.SHIP


_fallback_warned_models: set[str] = set()


def validate_configured_fallbacks(
    base_url: str,
    api_key: str | None,
    fallback_models: list[str],
    console: Console | None = None,
) -> list[str]:
    """Validate configured fallback models against provider's /models endpoint and warn once visibly."""
    global _fallback_warned_models
    if not fallback_models:
        return []

    from cry.commands.check import _probe_provider_models

    c = console or Console()
    ok, available_models, _ = _probe_provider_models(base_url, api_key)
    missing: list[str] = []
    if ok and available_models:
        for model in fallback_models:
            if model not in available_models:
                missing.append(model)
                if model not in _fallback_warned_models:
                    _fallback_warned_models.add(model)
                    c.print(
                        f"[bold yellow]Warning:[/bold yellow] Configured fallback model '{model}' "
                        f"is not offered by the provider at {base_url}. Run 'cry check' to view available models."
                    )
    return missing


def _scan_single_target_file(
    file_path: Path,
    base_dir: Path,
    *,
    include_tests_and_docs: bool,
    file_errors: list[str],
    all_manifests: bool = False,
) -> list[Finding]:
    """Run all applicable per-file scanners on one file with per-scanner error isolation."""
    findings: list[Finding] = []
    with file_error_scope(file_errors, base_dir):
        try:
            findings.extend(
                SecretsScanner().scan_file(
                    file_path,
                    base_dir,
                    include_tests_and_docs=include_tests_and_docs,
                    errors=file_errors,
                )
            )
        except Exception as exc:
            record_file_error(
                file_path,
                base_dir,
                exc,
                scanner_name="cry-secrets",
                errors=file_errors,
                logger=logger,
            )

        try:
            findings.extend(
                SASTScanner().scan_file(
                    file_path,
                    base_dir,
                    include_tests_and_docs=include_tests_and_docs,
                    errors=file_errors,
                )
            )
        except Exception as exc:
            record_file_error(
                file_path, base_dir, exc, scanner_name="cry-sast", errors=file_errors, logger=logger
            )

        if all_manifests or file_path.name.lower() in (
            "package.json",
            "requirements.txt",
            "pipfile",
        ):
            try:
                findings.extend(
                    DependencyScanner().scan_file(file_path, base_dir, errors=file_errors)
                )
            except Exception as exc:
                record_file_error(
                    file_path,
                    base_dir,
                    exc,
                    scanner_name="cry-sca",
                    errors=file_errors,
                    logger=logger,
                )

        try:
            findings.extend(
                scan_network_code_patterns(
                    file_path,
                    include_tests_and_docs=include_tests_and_docs,
                    errors=file_errors,
                )
            )
        except Exception as exc:
            record_file_error(
                file_path,
                base_dir,
                exc,
                scanner_name="cry-network",
                errors=file_errors,
                logger=logger,
            )
    return findings


def run_scan(
    target: str | list[str],
    full: bool,
    no_ai: bool,
    json_output: Path | None,
    markdown_output: Path | None,
    model: str | None,
    base_url: str | None,
    api_key: str | None,
    include_vendor: bool,
    include_tests_and_docs: bool,
    console: Console,
    show_all_in_terminal: bool = False,
    fail_on: str = "blocker",
    baseline: str | None = None,
    use_baseline: bool = False,
    show_suppressed: bool = False,
    sarif_output: Path | None = None,
    ci: bool = False,
    changed_only: str | None = None,
    legacy_default: bool = False,
) -> int:
    """Scan a codebase, single file, multiple files, or public Git repo for secrets & vulnerabilities."""
    fail_on_clean = (fail_on or "blocker").strip().lower()
    if fail_on_clean not in ("blocker", "warning", "never"):
        console.print(
            f"[bold red]Error: Invalid --fail-on option '{fail_on}'. Expected 'blocker', 'warning', or 'never'.[/bold red]"
        )
        return ExitCode.ERROR

    # Prevent '--baseline --other-flag' from silently consuming an option flag as a filename
    if baseline and baseline.strip().startswith("-"):
        console.print(
            f"[bold red]Error: '--baseline' requires an explicit file path (received option '{baseline}').[/bold red]",
            soft_wrap=True,
        )
        console.print(
            "[dim]Tip: Use [bold]--use-baseline[/bold] to automatically load .cry-baseline.json without a path argument, "
            "or pass [bold]--baseline <path>[/bold].[/dim]",
            soft_wrap=True,
        )
        return ExitCode.ERROR

    if use_baseline and not baseline:
        baseline = ".cry-baseline.json"

    if ci:
        # CI mode: plain console output with no animations or color escapes
        console = Console(no_color=True, highlight=False, force_terminal=False)

    if model or base_url or (api_key is not None):
        settings.override(model=model, base_url=base_url, api_key=api_key)

    start_time = time.time()
    provider_type = "Local (Private)" if settings.is_local_llm() else "Cloud API"

    # Handle multiple file targets (e.g. from pre-commit hooks or multi-file arguments)
    if isinstance(target, list) and len(target) > 1:
        resolved_files = [Path(f).resolve() for f in target if Path(f).resolve().is_file()]
        if not resolved_files:
            console.print("[dim]No valid files found to scan in target list.[/dim]")
            return ExitCode.SHIP

        import os

        try:
            common_root = Path(os.path.commonpath([str(f.parent) for f in resolved_files]))
        except Exception:
            common_root = resolved_files[0].parent

        multi_all: list[Finding] = []
        multi_errors: list[str] = []

        for f_path in resolved_files:
            multi_all.extend(
                _scan_single_target_file(
                    f_path,
                    common_root,
                    include_tests_and_docs=include_tests_and_docs,
                    file_errors=multi_errors,
                )
            )

        console.print(f"  [dim]• Files scanned:[/dim]          {len(resolved_files)}")
        console.print(f"  [dim]• Findings detected:[/dim]      {len(multi_all)}")

        return _run_triage_and_report(
            all_findings=multi_all,
            target_path=common_root,
            display_target=f"{len(resolved_files)} staged/specified files",
            no_ai=no_ai,
            json_output=json_output,
            markdown_output=markdown_output,
            start_time=start_time,
            include_tests_and_docs=include_tests_and_docs,
            console=console,
            show_all_findings=show_all_in_terminal,
            fail_on=fail_on_clean,
            baseline=baseline,
            show_suppressed=show_suppressed,
            sarif_output=sarif_output,
            ci=ci,
            file_errors=multi_errors,
        )

    if isinstance(target, list):
        target = target[0] if len(target) == 1 else "."

    is_full_scan = full or target.strip().lower() == "full"
    if target.strip().lower() == "full":
        target = "."

    # 1. Handle Remote Git Repository URL
    if is_git_repository_url(target):
        if not shutil.which("git"):
            console.print("[bold red]Error: Git CLI is not installed or not in PATH.[/bold red]")
            console.print("[dim]Install Git or clone the repository locally to scan it.[/dim]")
            return ExitCode.ERROR

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            console.print(
                Panel.fit(
                    f"[bold cyan]CRY Security Scanner v{__version__}[/bold cyan]\n"
                    f"Target: [yellow]{target}[/yellow] (Remote Git Repository)\n"
                    f"AI Triage: [green]{'Disabled (--no-ai)' if no_ai else f'{settings.LLM_MODEL} ({provider_type})'}[/green]",
                    border_style="cyan",
                )
            )

            with console.status(f"[bold cyan]Cloning {target} (shallow)...[/bold cyan]"):
                res = subprocess.run(
                    ["git", "clone", "--depth", "1", target, str(temp_path)],
                    capture_output=True,
                    text=True,
                )
                if res.returncode != 0:
                    console.print(
                        f"[bold red]Failed to clone Git repository:[/bold red]\n{res.stderr.strip()}"
                    )
                    return ExitCode.ERROR

            return _execute_scan(
                scan_dir=temp_path,
                display_target=target,
                no_ai=no_ai,
                json_output=json_output,
                markdown_output=markdown_output,
                start_time=start_time,
                is_full_scan=is_full_scan,
                legacy_default=legacy_default,
                include_vendor=include_vendor,
                include_tests_and_docs=include_tests_and_docs,
                console=console,
                show_all_in_terminal=show_all_in_terminal,
                fail_on=fail_on_clean,
                baseline=baseline,
                show_suppressed=show_suppressed,
                sarif_output=sarif_output,
                ci=ci,
            )

    # 2. Handle Non-Git Website URL
    if is_http_url(target):
        console.print(
            Panel.fit(
                "[bold yellow]Website URL Detected[/bold yellow]\n\n"
                "CRY specializes in deep static code analysis (SAST) and credential leak detection (Secrets).\n"
                "[cyan]Dynamic Application Security Testing (DAST) for live hosted websites is scheduled for v0.2.0![/cyan]\n\n"
                "To scan this application's source code now, provide its local folder or Git repository URL:\n"
                "  [bold]cry scan https://github.com/your-org/your-repo[/bold]\n"
                "  [bold]cry scan ./local-project-directory[/bold]",
                border_style="yellow",
            )
        )
        return ExitCode.ERROR

    # 3. Handle Local File or Directory
    target_path = Path(target).resolve()
    if not target_path.exists():
        console.print(f"[bold red]Target path does not exist: {target}[/bold red]")
        console.print("[dim]Please pass a valid local folder, file path, or public Git URL.[/dim]")
        return ExitCode.ERROR

    if is_full_scan:
        engines_line = (
            "Engines: [cyan]Secrets[/cyan] + [cyan]SAST[/cyan] + [cyan]Supply-Chain (SCA)[/cyan] "
            "+ [cyan]Config & Git[/cyan] + [cyan]Network (SSRF)[/cyan]"
        )
        title = f"[bold cyan]CRY Security Scanner v{__version__} — FULL PROJECT AUDIT[/bold cyan]\n"
        target_line = f"Target: [yellow]{target_path}[/yellow] (Whole Project Deep Scan)\n"
    elif legacy_default:
        engines_line = (
            "Engines: [cyan]Secrets[/cyan] + [cyan]SAST[/cyan] only "
            "([dim]--legacy-default: pre-0.5.3 behavior[/dim])"
        )
        title = f"[bold cyan]CRY Security Scanner v{__version__}[/bold cyan]\n"
        target_line = f"Target: [yellow]{target_path}[/yellow]\n"
    else:
        engines_line = (
            "Engines: [cyan]Secrets[/cyan] + [cyan]SAST[/cyan] + [cyan]Supply-Chain (SCA)[/cyan] "
            "+ [cyan]Config & Git[/cyan] ([dim]use --full to also run Network/SSRF[/dim])"
        )
        title = f"[bold cyan]CRY Security Scanner v{__version__}[/bold cyan]\n"
        target_line = f"Target: [yellow]{target_path}[/yellow]\n"

    banner_content = (
        f"{title}{target_line}{engines_line}\n"
        f"AI Triage: [green]{'Disabled (--no-ai)' if no_ai else f'{settings.LLM_MODEL} ({provider_type})'}[/green]"
    )
    if not ci:
        console.print(Panel.fit(banner_content, border_style="cyan"))

    # 4. Handle --changed-only [ref] filter
    if changed_only is not None and target_path.is_dir():
        from cry.git_diff import get_changed_files_relative_to_ref

        changed_files = get_changed_files_relative_to_ref(
            target_path, git_ref=changed_only, console=console
        )
        if changed_files is not None:
            if len(changed_files) == 0:
                console.print(
                    "  [bold green]✔ No changed files detected relative to Git ref. Nothing to scan.[/bold green]"
                )
                report = VerdictReport(
                    verdict=Verdict.SHIP,
                    summary=f"No changed files detected relative to {changed_only}. Application safe to ship.",
                    target=str(target_path),
                )
                print_verdict_report(report)
                if json_output:
                    from cry.reporters.json_reporter import export_json_report

                    export_json_report(report, json_output)
                if markdown_output:
                    from cry.reporters.markdown import export_markdown_report

                    export_markdown_report(report, markdown_output)
                if sarif_output:
                    from cry.reporters.sarif import export_sarif_report

                    export_sarif_report(report, sarif_output)
                return ExitCode.SHIP

            # Scan only changed files
            all_findings: list[Finding] = []
            changed_errors: list[str] = []

            for cf in changed_files:
                all_findings.extend(
                    _scan_single_target_file(
                        cf,
                        target_path,
                        include_tests_and_docs=include_tests_and_docs,
                        file_errors=changed_errors,
                    )
                )

            console.print(f"  [dim]• Findings detected in changed files:[/dim] {len(all_findings)}")
            return _run_triage_and_report(
                all_findings=all_findings,
                target_path=target_path,
                display_target=str(target_path),
                no_ai=no_ai,
                json_output=json_output,
                markdown_output=markdown_output,
                start_time=start_time,
                include_tests_and_docs=include_tests_and_docs,
                console=console,
                show_all_findings=show_all_in_terminal,
                fail_on=fail_on_clean,
                baseline=baseline,
                show_suppressed=show_suppressed,
                sarif_output=sarif_output,
                ci=ci,
                file_errors=changed_errors,
            )

    if target_path.is_file():
        # Single file scan
        single_errors: list[str] = []
        with console.status("[bold cyan]Scanning single file for flaws & secrets...[/bold cyan]"):
            all_findings = _scan_single_target_file(
                target_path,
                target_path.parent,
                include_tests_and_docs=include_tests_and_docs,
                file_errors=single_errors,
                all_manifests=True,
            )
        console.print(f"  [dim]• Findings detected:[/dim] {len(all_findings)}")

        return _run_triage_and_report(
            all_findings=all_findings,
            target_path=target_path.parent,
            display_target=str(target_path),
            no_ai=no_ai,
            json_output=json_output,
            markdown_output=markdown_output,
            start_time=start_time,
            include_tests_and_docs=include_tests_and_docs,
            console=console,
            show_all_findings=show_all_in_terminal,
            fail_on=fail_on_clean,
            baseline=baseline,
            show_suppressed=show_suppressed,
            sarif_output=sarif_output,
            ci=ci,
            file_errors=single_errors,
        )
    else:
        # Directory scan
        return _execute_scan(
            scan_dir=target_path,
            display_target=str(target_path),
            no_ai=no_ai,
            json_output=json_output,
            markdown_output=markdown_output,
            start_time=start_time,
            is_full_scan=is_full_scan,
            legacy_default=legacy_default,
            include_vendor=include_vendor,
            include_tests_and_docs=include_tests_and_docs,
            console=console,
            show_all_in_terminal=show_all_in_terminal,
            fail_on=fail_on_clean,
            baseline=baseline,
            show_suppressed=show_suppressed,
            sarif_output=sarif_output,
            ci=ci,
        )


_NEW_IN_V053_MARKER = "[New in v0.5.3] "


def _mark_new_in_v053(findings: list[Finding]) -> None:
    """Prefix finding titles with a one-release visibility marker.

    Dependency (SCA) and Config/Git audit findings moved from `--full`-only into the
    default `cry scan` path in v0.5.3. For users upgrading from an earlier version,
    these can appear with no code change on their part. The marker is cosmetic (title
    only) and should be removed in v0.5.4 once users have had one release to notice it.
    """
    for f in findings:
        if not f.title.startswith(_NEW_IN_V053_MARKER):
            f.title = f"{_NEW_IN_V053_MARKER}{f.title}"


def _execute_scan(
    scan_dir: Path,
    display_target: str,
    no_ai: bool,
    json_output: Path | None,
    markdown_output: Path | None,
    start_time: float,
    is_full_scan: bool = False,
    legacy_default: bool = False,
    include_vendor: bool = False,
    include_tests_and_docs: bool = False,
    console: Console | None = None,
    show_all_in_terminal: bool = False,
    fail_on: str = "blocker",
    baseline: str | None = None,
    show_suppressed: bool = False,
    sarif_output: Path | None = None,
    ci: bool = False,
) -> int:
    """Internal helper to scan directory and run triage."""
    c = console or Console()
    exclusion_stats = ExclusionStats()
    file_errors: list[str] = []

    # As of v0.5.3, Dependency (SCA) and Config/Git audit scanning run by default
    # (previously --full only), since measurement showed their cost is negligible
    # (~5s combined on a 7,000-file repo) against secrets+SAST's existing runtime.
    # --legacy-default restores the pre-0.5.3 behavior for one release cycle for
    # anyone who needs time to update a CI gate or baseline before adopting this.
    run_sca_and_config = is_full_scan or not legacy_default

    with file_error_scope(file_errors, scan_dir):
        with c.status("[bold cyan]Scanning for leaked secrets...[/bold cyan]"):
            secret_findings = scan_secrets(
                scan_dir,
                settings.MAX_FILE_SIZE_MB,
                include_vendor=include_vendor,
                stats=exclusion_stats,
                include_tests_and_docs=include_tests_and_docs,
                errors=file_errors,
            )
        c.print(f"  [dim]• Secrets scanner:[/dim]        {len(secret_findings)} finding(s)")

        with c.status("[bold cyan]Scanning for code vulnerabilities...[/bold cyan]"):
            sast_findings = scan_sast(
                scan_dir,
                settings.MAX_FILE_SIZE_MB,
                include_vendor=include_vendor,
                stats=exclusion_stats,
                include_tests_and_docs=include_tests_and_docs,
                errors=file_errors,
            )
        c.print(f"  [dim]• SAST scanner:[/dim]           {len(sast_findings)} finding(s)")

        all_findings = secret_findings + sast_findings
        sca_findings: list[Finding] = []
        config_findings: list[Finding] = []

        if run_sca_and_config:
            with c.status(
                "[bold cyan]Auditing dependencies & supply-chain manifests...[/bold cyan]"
            ):
                sca_findings = scan_dependencies(scan_dir, errors=file_errors)
            c.print(f"  [dim]• Supply-chain (SCA):[/dim]     {len(sca_findings)} finding(s)")

            with c.status(
                "[bold cyan]Auditing repository & environment configurations...[/bold cyan]"
            ):
                config_findings = scan_configurations(scan_dir, errors=file_errors)
            c.print(f"  [dim]• Config & Git auditor:[/dim]   {len(config_findings)} finding(s)")

            if not is_full_scan:
                # These only ran because of the new default, not an explicit --full ask.
                _mark_new_in_v053(sca_findings)
                _mark_new_in_v053(config_findings)

            all_findings = all_findings + sca_findings + config_findings

        if is_full_scan:
            with c.status(
                "[bold cyan]Auditing network endpoints & SSRF attack vectors...[/bold cyan]"
            ):
                net_findings = scan_network_code_patterns(
                    scan_dir,
                    include_vendor=include_vendor,
                    stats=exclusion_stats,
                    include_tests_and_docs=include_tests_and_docs,
                    errors=file_errors,
                )
            c.print(f"  [dim]• Network & SSRF scanner:[/dim] {len(net_findings)} finding(s)")

            all_findings = all_findings + net_findings

    if exclusion_stats.total_skipped > 0:
        c.print(
            f"  [dim]• Excluded files:[/dim]         {exclusion_stats.format_summary()} [dim](use --include-vendor to scan)[/dim]"
        )

    unscanned_languages = detect_unscanned_languages(scan_dir, include_vendor=include_vendor)
    if unscanned_languages:
        c.print(
            f"  [bold yellow]• Partial coverage:[/bold yellow]     "
            f"no scannable Python/JS/TS source found; detected {', '.join(sorted(unscanned_languages))} "
            "which CRY does not statically analyze"
        )

    return _run_triage_and_report(
        all_findings=all_findings,
        target_path=scan_dir,
        display_target=display_target,
        no_ai=no_ai,
        json_output=json_output,
        markdown_output=markdown_output,
        start_time=start_time,
        exclusion_stats=exclusion_stats,
        include_tests_and_docs=include_tests_and_docs,
        console=c,
        show_all_findings=show_all_in_terminal,
        fail_on=fail_on,
        baseline=baseline,
        show_suppressed=show_suppressed,
        sarif_output=sarif_output,
        ci=ci,
        file_errors=file_errors,
        unscanned_languages=unscanned_languages,
    )


def _run_triage_and_report(
    all_findings: list[Finding],
    target_path: Path,
    display_target: str,
    no_ai: bool,
    json_output: Path | None,
    markdown_output: Path | None,
    start_time: float,
    exclusion_stats: ExclusionStats | None = None,
    include_tests_and_docs: bool = False,
    console: Console | None = None,
    show_all_findings: bool = False,
    fail_on: str = "blocker",
    baseline: str | None = None,
    show_suppressed: bool = False,
    sarif_output: Path | None = None,
    ci: bool = False,
    file_errors: list[str] | None = None,
    unscanned_languages: set[str] | None = None,
) -> int:
    """Run AI or heuristic triage, print verdict, and export reports."""
    c = console or Console()

    # 1. Assign deterministic fingerprints
    assign_fingerprints(all_findings, base_dir=target_path)

    # 2. Check and apply inline cry-ignore directives
    apply_inline_suppressions(all_findings, base_dir=target_path, console=c)

    # 3. Check and apply baseline snapshot
    if baseline:
        b_path = Path(baseline)
        resolved_b = b_path if b_path.is_absolute() else (target_path / b_path)
        if not resolved_b.is_file() and b_path.name in (".cry-baseline.json", ""):
            if (target_path / ".cry-baseline.json").is_file():
                resolved_b = target_path / ".cry-baseline.json"
            elif Path(".cry-baseline.json").is_file():
                resolved_b = Path(".cry-baseline.json")

        if resolved_b.is_file():
            _, _, baselined_count, _ = filter_baseline_findings(all_findings, resolved_b, console=c)
            c.print(
                f"  [dim]• Baselined findings:[/dim]    {baselined_count} (ignored from active gating)"
            )
        else:
            c.print(f"[bold yellow]Warning: Baseline file '{baseline}' not found.[/bold yellow]")

    # 4. Separate active findings from suppressed and baselined findings
    active_findings: list[Finding] = []
    suppressed_findings: list[Finding] = []
    baselined_items: list[Finding] = []

    for f in all_findings:
        if f.is_baselined:
            baselined_items.append(f)
        elif f.is_suppressed:
            suppressed_findings.append(f)
        else:
            active_findings.append(f)

    # 5. Triage active findings only
    triage_engine = TriageEngine()
    if no_ai:
        report = triage_engine._heuristic_fallback(
            active_findings, target_path, include_tests_and_docs=include_tests_and_docs
        )
    else:
        if triage_engine.client.is_configured and triage_engine.client.fallback_models:
            validate_configured_fallbacks(
                triage_engine.client.base_url,
                triage_engine.client.api_key,
                triage_engine.client.fallback_models,
                console=c,
            )
        with c.status("[bold cyan]Performing AI context triage & risk analysis...[/bold cyan]"):
            report = asyncio.run(
                triage_engine.triage_findings(
                    active_findings, target_path, include_tests_and_docs=include_tests_and_docs
                )
            )

    report.target = display_target
    report.scan_duration_seconds = round(time.time() - start_time, 2)
    if exclusion_stats and exclusion_stats.total_skipped > 0:
        report.skipped_files_count = exclusion_stats.total_skipped
        report.skipped_files_summary = exclusion_stats.format_summary()
        if report.skipped_files_summary not in report.summary:
            report.summary += f" [Excluded: {report.skipped_files_summary}.]"
    if file_errors:
        deduped_errors = list(dict.fromkeys(file_errors))
        n_err = count_distinct_error_files(deduped_errors)
        report.file_errors = deduped_errors
        report.file_errors_count = n_err
        verdict_note = (
            f"{report.verdict.value} "
            f"({n_err} {'file' if n_err == 1 else 'files'} could not be analyzed)"
        )
        if verdict_note not in report.summary:
            report.summary += f" [{verdict_note}]"
    if unscanned_languages:
        langs = ", ".join(sorted(unscanned_languages))
        report.coverage = {"partial": True, "unscanned_languages": sorted(unscanned_languages)}
        coverage_note = (
            f"Partial coverage: no Python/JS/TS source found to analyze; "
            f"{langs} files in this project were not scanned."
        )
        if coverage_note not in report.summary:
            report.summary += f" [{coverage_note}]"

    # 6. Populate suppressed and baselined findings in report for transparency
    report.suppressed = [
        TriagedFinding(
            finding=f,
            status=TriageStatus.LIKELY_FALSE_POSITIVE,
            exploitability_reasoning=f"Inline suppression: {f.suppression_reason or 'cry-ignore'}",
            plain_english_explanation="Suppressed via inline cry-ignore directive.",
            fix_recommendation="",
        )
        for f in suppressed_findings
    ]
    report.baselined = [
        TriagedFinding(
            finding=f,
            status=TriageStatus.LIKELY_FALSE_POSITIVE,
            exploitability_reasoning=f"Tracked in baseline snapshot: {f.suppression_reason or '.cry-baseline.json'}",
            plain_english_explanation="Recorded in .cry-baseline.json.",
            fix_recommendation="",
        )
        for f in baselined_items
    ]
    report.suppressed_count = len(suppressed_findings)
    report.baselined_count = len(baselined_items)
    report.total_raw_findings = len(all_findings)

    if ci:
        # Deterministic sorting for CI runs
        def _sort_key(tf: TriagedFinding) -> tuple[str, int, str, str]:
            return (
                tf.finding.file_path or "",
                tf.finding.line_start or 0,
                tf.finding.rule_id,
                tf.finding.fingerprint,
            )

        report.blockers.sort(key=_sort_key)
        report.warnings.sort(key=_sort_key)
        report.likely_false_positives.sort(key=_sort_key)
        report.suppressed.sort(key=_sort_key)
        report.baselined.sort(key=_sort_key)

    # Print Report
    print_verdict_report(report, all_findings=show_all_findings, show_suppressed=show_suppressed)

    # Optional Exports
    if json_output:
        saved_json = export_json_report(report, json_output)
        c.print(f"[dim]JSON report saved to: [cyan]{saved_json}[/cyan][/dim]")

    if markdown_output:
        saved_md = export_markdown_report(report, markdown_output)
        c.print(f"[dim]Markdown report saved to: [cyan]{saved_md}[/cyan][/dim]")

    if sarif_output:
        from cry.reporters.sarif import export_sarif_report

        saved_sarif = export_sarif_report(report, sarif_output)
        c.print(f"[dim]SARIF 2.1.0 report saved to: [cyan]{saved_sarif}[/cyan][/dim]")

    return compute_exit_code(report.verdict, fail_on=fail_on)
