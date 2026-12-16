"""Command Line Interface for CRY with interactive welcome menu."""

from __future__ import annotations

import contextlib
import logging
import os
import sys
import traceback
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from typer.core import TyperGroup

from cry.commands.baseline import baseline_app
from cry.commands.check import _probe_provider_models, run_check, run_version
from cry.commands.eval import run_eval
from cry.commands.fix import run_fix
from cry.commands.menu import (
    BANNER,
    print_banner,
    run_configure_wizard,
    run_guide,
    run_interactive_menu,
)
from cry.commands.net import run_net
from cry.commands.pr_comment import run_pr_comment
from cry.commands.rules import run_list_rules, run_test_rules
from cry.commands.scan import ExitCode, is_git_repository_url, is_http_url, run_scan

logger = logging.getLogger(__name__)


def _make_stdio_encoding_safe() -> None:
    """Prevent UnicodeEncodeError crashes on legacy Windows consoles (cp1252)
    that can't render emoji/unicode in finding titles, by replacing
    unencodable characters instead of raising.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            with contextlib.suppress(ValueError, OSError):
                reconfigure(errors="replace")


_make_stdio_encoding_safe()


def _is_debug_enabled(args: Sequence[str] | None = None) -> bool:
    """Return True when --debug CLI flag or CRY_DEBUG env var is enabled."""
    env_flag = os.environ.get("CRY_DEBUG", "").strip().lower()
    if env_flag in ("1", "true", "yes", "on"):
        return True
    return bool(args and "--debug" in args)


class CryGroup(TyperGroup):
    """Top-level command group catching unhandled internal errors with exit code 3."""

    def main(
        self,
        args: Sequence[str] | None = None,
        prog_name: str | None = None,
        complete_var: str | None = None,
        standalone_mode: bool = True,
        windows_expand_args: bool = True,
        **extra: Any,
    ) -> Any:
        arg_list = list(args) if args is not None else sys.argv[1:]
        debug_enabled = _is_debug_enabled(arg_list)
        try:
            return super().main(
                args=args,
                prog_name=prog_name,
                complete_var=complete_var,
                standalone_mode=standalone_mode,
                windows_expand_args=windows_expand_args,
                **extra,
            )
        except (typer.Exit, typer.Abort, typer.exceptions.TyperException):
            raise
        except Exception as exc:
            logger.debug("Unhandled internal error in CRY CLI: %s", exc)
            typer.echo("CRY hit an internal error; run with --debug for details", err=True)
            if debug_enabled:
                typer.echo(traceback.format_exc(), err=True)
            if standalone_mode:
                sys.exit(ExitCode.ERROR)
            return ExitCode.ERROR


app = typer.Typer(
    name="cry",
    cls=CryGroup,
    help=(
        "CRY: Open-source code security and triage platform for indie developers and small teams. "
        "Exit codes: 0=SHIP, 1=FIX_FIRST (with --fail-on warning), 2=DONT_SHIP, 3=tool/config/internal error."
    ),
    no_args_is_help=False,
)
app.add_typer(baseline_app, name="baseline")
console = Console()


def _unwrap_param(val: Any, default: Any = None) -> Any:
    """Safely unwrap Typer ParameterInfo when command functions are invoked directly in Python."""
    if isinstance(val, typer.models.ParameterInfo):
        return val.default if val.default is not ... else default
    return val


def interactive_menu() -> None:
    """Interactive terminal menu for guided navigation."""
    run_interactive_menu(console)


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    debug: bool = typer.Option(
        False,
        "--debug",
        help="Show full traceback when an unexpected internal error occurs (or set CRY_DEBUG=1).",
    ),
) -> None:
    """CRY entrypoint: launches interactive menu if no command is specified."""
    _ = debug
    if ctx.invoked_subcommand is None:
        interactive_menu()


@app.command("configure")
def configure_wizard() -> None:
    """Interactive wizard to configure LLM API keys and model endpoints in .env."""
    run_configure_wizard(console)


@app.command()
def guide() -> None:
    """Print the quickstart guide and CLI command cheat sheet."""
    run_guide(console)


@app.command()
def version(
    debug: bool = typer.Option(
        False,
        "--debug",
        help="Show full traceback when an unexpected internal error occurs (or set CRY_DEBUG=1).",
    ),
) -> None:
    """Print the version of CRY."""
    _ = debug
    run_version(console)


@app.command()
def check(
    debug: bool = typer.Option(
        False,
        "--debug",
        help="Show full traceback when an unexpected internal error occurs (or set CRY_DEBUG=1).",
    ),
) -> None:
    """Validate configuration, API key presence, provider reachability, and scanner readiness."""
    _ = debug
    run_check(console)


@app.command()
def scan(
    target: list[str] = typer.Argument(
        None,
        help="Local file path(s), directory path, public Git repository URL, or 'full' for complete project scan",
    ),
    full: bool = typer.Option(
        False,
        "--full",
        "-f",
        help=(
            "Also run the Network/SSRF code-pattern scanner "
            "(Secrets, SAST, Supply-Chain (SCA), and Config/Git audit run by default since v0.5.3)"
        ),
    ),
    legacy_default: bool = typer.Option(
        False,
        "--legacy-default",
        help=(
            "Restore the pre-0.5.3 default: only run Secrets + SAST (skip SCA and Config/Git "
            "audit unless --full is also passed). Temporary migration flag, removed in v0.6.0."
        ),
    ),
    no_ai: bool = typer.Option(
        False,
        "--no-ai",
        help="Skip AI triage and output deep rule-based heuristic findings",
    ),
    json_output: Path | None = typer.Option(
        None,
        "--json",
        "-o",
        help="Path to export report as JSON (e.g. -o cry_report.json)",
    ),
    markdown_output: Path | None = typer.Option(
        None,
        "--markdown",
        "-m",
        help="Path to export report as Markdown (e.g. -m AUDIT.md)",
    ),
    model: str | None = typer.Option(
        None,
        "--model",
        help="AI model identifier for triage (e.g. openai/gpt-oss-120b, llama3.3:70b)",
    ),
    base_url: str | None = typer.Option(
        None,
        "--base-url",
        help="Custom OpenAI-compatible LLM endpoint URL",
    ),
    api_key: str | None = typer.Option(
        None,
        "--api-key",
        help="API key for custom model endpoint",
    ),
    include_vendor: bool = typer.Option(
        False,
        "--include-vendor",
        help="Include vendor, minified, bundled, and gitignored files in the scan",
    ),
    include_tests_and_docs: bool = typer.Option(
        False,
        "--include-tests-and-docs",
        "--include-tests",
        help="Scan test fixtures, build configs, and documentation files at full blocker severity",
    ),
    all_findings: bool = typer.Option(
        False,
        "--all",
        "-a",
        help="Display all findings in the terminal without truncation",
    ),
    fail_on: str = typer.Option(
        "blocker",
        "--fail-on",
        help="Failure gate threshold: 'blocker' (exit 2 only on blockers; default), 'warning' (exit 1 on warnings, 2 on blockers), or 'never' (always exit 0)",
    ),
    baseline: str | None = typer.Option(
        None,
        "--baseline",
        "-b",
        help="Path to a custom baseline JSON file (use --use-baseline for default .cry-baseline.json)",
    ),
    use_baseline: bool = typer.Option(
        False,
        "--use-baseline",
        help="Load .cry-baseline.json from the scan target (or current directory) automatically",
    ),
    show_suppressed: bool = typer.Option(
        False,
        "--show-suppressed",
        help="Display suppressed and baselined findings with explanations in terminal",
    ),
    report_format: str | None = typer.Option(
        None,
        "--format",
        help="Output report format: 'sarif', 'json', or 'markdown'",
    ),
    sarif: Path | None = typer.Option(
        None,
        "--sarif",
        help="Path to export report as SARIF 2.1.0 (e.g. results.sarif)",
    ),
    ci: bool = typer.Option(
        False,
        "--ci",
        help="Run in non-interactive CI mode (plain output, deterministic ordering)",
    ),
    changed_only: str | None = typer.Option(
        None,
        "--changed-only",
        help="Scan only files changed relative to Git ref (pass 'auto', 'main', 'origin/main', etc.)",
    ),
    debug: bool = typer.Option(
        False,
        "--debug",
        help="Show full traceback when an unexpected internal error occurs (or set CRY_DEBUG=1).",
    ),
) -> None:
    """Scan a codebase, single file, or public Git repo for secrets & vulnerabilities."""
    _ = debug
    raw_target = _unwrap_param(target, None)
    target_val: str | list[str]
    if raw_target is None:
        target_val = "."
    elif isinstance(raw_target, (list, tuple)):
        if len(raw_target) == 0:
            target_val = "."
        elif len(raw_target) == 1:
            target_val = str(raw_target[0])
        else:
            target_val = [str(x) for x in raw_target]
    else:
        target_val = str(raw_target)
    full_val = bool(_unwrap_param(full, False))
    legacy_default_val = bool(_unwrap_param(legacy_default, False))
    no_ai_val = bool(_unwrap_param(no_ai, False))
    include_vendor_val = bool(_unwrap_param(include_vendor, False))
    include_tests_and_docs_val = bool(_unwrap_param(include_tests_and_docs, False))
    all_findings_val = bool(_unwrap_param(all_findings, False))
    json_output_val = _unwrap_param(json_output, None)
    markdown_output_val = _unwrap_param(markdown_output, None)
    model_val = _unwrap_param(model, None)
    base_url_val = _unwrap_param(base_url, None)
    api_key_val = _unwrap_param(api_key, None)
    fail_on_val = str(_unwrap_param(fail_on, "blocker"))
    baseline_val = _unwrap_param(baseline, None)
    use_baseline_val = bool(_unwrap_param(use_baseline, False))
    show_suppressed_val = bool(_unwrap_param(show_suppressed, False))
    format_val = _unwrap_param(report_format, None)
    sarif_val = _unwrap_param(sarif, None)
    ci_val = bool(_unwrap_param(ci, False))
    changed_only_val = _unwrap_param(changed_only, None)

    # Resolve output formats and paths
    fmt_lower = (format_val or "").strip().lower()
    if fmt_lower and fmt_lower not in ("sarif", "json", "markdown", "md"):
        typer.echo(
            f"Error: invalid --format value '{format_val}'. "
            "Expected one of: sarif, json, markdown, md.",
            err=True,
        )
        raise typer.Exit(code=ExitCode.ERROR)
    sarif_output_val = sarif_val
    if json_output_val:
        if fmt_lower == "sarif" or json_output_val.suffix.lower() == ".sarif":
            sarif_output_val = json_output_val
            json_output_val = None
        elif fmt_lower in ("markdown", "md") or json_output_val.suffix.lower() in (
            ".md",
            ".markdown",
        ):
            markdown_output_val = json_output_val
            json_output_val = None

    exit_code = run_scan(
        target=target_val,
        full=full_val,
        no_ai=no_ai_val,
        json_output=json_output_val,
        markdown_output=markdown_output_val,
        model=model_val,
        base_url=base_url_val,
        api_key=api_key_val,
        include_vendor=include_vendor_val,
        include_tests_and_docs=include_tests_and_docs_val,
        console=console,
        show_all_in_terminal=all_findings_val,
        fail_on=fail_on_val,
        baseline=baseline_val,
        use_baseline=use_baseline_val,
        show_suppressed=show_suppressed_val,
        sarif_output=sarif_output_val,
        ci=ci_val,
        changed_only=changed_only_val,
        legacy_default=legacy_default_val,
    )
    raise typer.Exit(code=exit_code)


@app.command()
def full(
    no_ai: bool = typer.Option(
        False,
        "--no-ai",
        help="Skip AI triage and output deep rule-based heuristic findings",
    ),
    include_vendor: bool = typer.Option(
        False,
        "--include-vendor",
        help="Include vendor, minified, bundled, and gitignored files in the scan",
    ),
    include_tests_and_docs: bool = typer.Option(
        False,
        "--include-tests-and-docs",
        "--include-tests",
        help="Scan test fixtures, build configs, and documentation files at full blocker severity",
    ),
    json_output: Path | None = typer.Option(
        None,
        "--json",
        "-o",
        help="Path to export report as JSON (e.g. -o cry_report.json)",
    ),
    markdown_output: Path | None = typer.Option(
        None,
        "--markdown",
        "-m",
        help="Path to export report as Markdown (e.g. -m AUDIT.md)",
    ),
    model: str | None = typer.Option(
        None,
        "--model",
        help="AI model identifier for triage (e.g. openai/gpt-oss-120b, llama3.3:70b)",
    ),
    base_url: str | None = typer.Option(
        None,
        "--base-url",
        help="Custom OpenAI-compatible LLM endpoint URL",
    ),
    api_key: str | None = typer.Option(
        None,
        "--api-key",
        help="API key for custom model endpoint",
    ),
    all_findings: bool = typer.Option(
        False,
        "--all",
        "-a",
        help="Display all findings in the terminal without truncation",
    ),
    fail_on: str = typer.Option(
        "blocker",
        "--fail-on",
        help="Failure gate threshold: 'blocker' (exit 2 only on blockers; default), 'warning' (exit 1 on warnings, 2 on blockers), or 'never' (always exit 0)",
    ),
    baseline: str | None = typer.Option(
        None,
        "--baseline",
        "-b",
        help="Path to a custom baseline JSON file (use --use-baseline for default .cry-baseline.json)",
    ),
    use_baseline: bool = typer.Option(
        False,
        "--use-baseline",
        help="Load .cry-baseline.json from the scan target (or current directory) automatically",
    ),
    show_suppressed: bool = typer.Option(
        False,
        "--show-suppressed",
        help="Display suppressed and baselined findings with explanations in terminal",
    ),
    report_format: str | None = typer.Option(
        None,
        "--format",
        help="Output report format: 'sarif', 'json', or 'markdown'",
    ),
    sarif: Path | None = typer.Option(
        None,
        "--sarif",
        help="Path to export report as SARIF 2.1.0 (e.g. results.sarif)",
    ),
    ci: bool = typer.Option(
        False,
        "--ci",
        help="Run in non-interactive CI mode (plain output, deterministic ordering)",
    ),
    changed_only: str | None = typer.Option(
        None,
        "--changed-only",
        help="Scan only files changed relative to Git ref (pass 'auto', 'main', 'origin/main', etc.)",
    ),
    debug: bool = typer.Option(
        False,
        "--debug",
        help="Show full traceback when an unexpected internal error occurs (or set CRY_DEBUG=1).",
    ),
) -> None:
    """Scan the entire project for all vulnerabilities, secrets, dependencies, and configuration flaws."""
    _ = debug
    no_ai_val = bool(_unwrap_param(no_ai, False))
    include_vendor_val = bool(_unwrap_param(include_vendor, False))
    include_tests_and_docs_val = bool(_unwrap_param(include_tests_and_docs, False))
    all_findings_val = bool(_unwrap_param(all_findings, False))
    json_output_val = _unwrap_param(json_output, None)
    markdown_output_val = _unwrap_param(markdown_output, None)
    model_val = _unwrap_param(model, None)
    base_url_val = _unwrap_param(base_url, None)
    api_key_val = _unwrap_param(api_key, None)
    fail_on_val = str(_unwrap_param(fail_on, "blocker"))
    baseline_val = _unwrap_param(baseline, None)
    use_baseline_val = bool(_unwrap_param(use_baseline, False))
    show_suppressed_val = bool(_unwrap_param(show_suppressed, False))
    format_val = _unwrap_param(report_format, None)
    sarif_val = _unwrap_param(sarif, None)
    ci_val = bool(_unwrap_param(ci, False))
    changed_only_val = _unwrap_param(changed_only, None)

    scan(
        target=["."],
        full=True,
        no_ai=no_ai_val,
        include_vendor=include_vendor_val,
        include_tests_and_docs=include_tests_and_docs_val,
        all_findings=all_findings_val,
        json_output=json_output_val,
        markdown_output=markdown_output_val,
        model=model_val,
        base_url=base_url_val,
        api_key=api_key_val,
        fail_on=fail_on_val,
        baseline=baseline_val,
        use_baseline=use_baseline_val,
        show_suppressed=show_suppressed_val,
        report_format=format_val,
        sarif=sarif_val,
        ci=ci_val,
        changed_only=changed_only_val,
    )


@app.command()
def net(
    target: str = typer.Argument(
        ".",
        help="Domain name, IP address, URL, or '.' for automated project network footprint & IP discovery",
    ),
    footprint: bool = typer.Option(
        False,
        "--footprint",
        "-f",
        help="Passive network footprint: scans codebase for URLs/IPs without sending network packets",
    ),
    deep: bool = typer.Option(
        False,
        "--deep",
        help="Perform deep active port probe and legacy TLS protocol review",
    ),
    ports: str | None = typer.Option(
        None,
        "--ports",
        "-p",
        help="Comma-separated port numbers or ranges (e.g. '80,443,8000-8010', max 100 ports)",
    ),
    allow_local: bool = typer.Option(
        False,
        "--allow-local",
        help="Explicitly allow active probing of localhost, 127.0.0.1, or private RFC-1918 addresses",
    ),
    authorize: bool = typer.Option(
        False,
        "--authorize",
        help="Verify proof-of-control for target domain via DNS TXT or HTTP well-known challenge",
    ),
    yes: bool = typer.Option(
        False,
        "--yes",
        "-y",
        help="Confirm execution of deep active network scan without interactive prompt",
    ),
    markdown_output: Path | None = typer.Option(
        None,
        "--markdown",
        "-m",
        help="Path to export network intelligence report as Markdown (e.g. -m NET_REPORT.md)",
    ),
) -> None:
    """Perform passive network footprint discovery (default) or authorized live host security analysis."""
    target_val = str(_unwrap_param(target, "."))
    footprint_val = bool(_unwrap_param(footprint, False))
    deep_val = bool(_unwrap_param(deep, False))
    ports_val = _unwrap_param(ports, None)
    allow_local_val = bool(_unwrap_param(allow_local, False))
    authorize_val = bool(_unwrap_param(authorize, False))
    yes_val = bool(_unwrap_param(yes, False))
    markdown_output_val = _unwrap_param(markdown_output, None)

    run_net(
        target=target_val,
        footprint=footprint_val,
        deep=deep_val,
        ports=ports_val,
        allow_local=allow_local_val,
        authorize=authorize_val,
        yes=yes_val,
        markdown_output=markdown_output_val,
        console=console,
    )


@app.command("eval")
def eval_command(
    model: str | None = typer.Option(
        None,
        "--model",
        help="AI model name to benchmark (e.g. openai/gpt-oss-120b, llama3.3:70b)",
    ),
    base_url: str | None = typer.Option(
        None,
        "--base-url",
        help="OpenAI-compatible inference endpoint URL",
    ),
    api_key: str | None = typer.Option(
        None,
        "--api-key",
        help="API key for custom model endpoint",
    ),
    no_ai: bool = typer.Option(
        False,
        "--no-ai",
        help="Evaluate offline deterministic heuristic baseline",
    ),
    compare: str | None = typer.Option(
        None,
        "--compare",
        help="Comma-separated list of models to benchmark side-by-side (e.g. --compare 'gpt-oss-120b,llama3.3:70b')",
    ),
    markdown_output: Path | None = typer.Option(
        None,
        "--markdown",
        "-m",
        help="Export benchmark report to Markdown (e.g. -m BENCHMARK.md)",
    ),
    real_apps: bool = typer.Option(
        False,
        "--real-apps",
        help="Run ground-truth benchmark against real open-source applications (OWASP NodeGoat)",
    ),
) -> None:
    """Benchmark an AI model or compare multiple models side-by-side on ground-truth security cases."""
    model_val = _unwrap_param(model, None)
    base_url_val = _unwrap_param(base_url, None)
    api_key_val = _unwrap_param(api_key, None)
    no_ai_val = bool(_unwrap_param(no_ai, False))
    compare_val = _unwrap_param(compare, None)
    markdown_output_val = _unwrap_param(markdown_output, None)
    real_apps_val = bool(_unwrap_param(real_apps, False))

    rc = run_eval(
        model=model_val,
        base_url=base_url_val,
        api_key=api_key_val,
        no_ai=no_ai_val,
        compare=compare_val,
        markdown_output=markdown_output_val,
        real_apps=real_apps_val,
        console=console,
    )
    if rc != 0:
        raise typer.Exit(code=rc)


@app.command(name="fix")
def fix(
    target: str = typer.Argument(
        ".",
        help="Local file or directory to scan and fix",
    ),
    report: Path | None = typer.Option(
        None,
        "--report",
        "-r",
        help="Path to existing JSON scan report to apply fixes from",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Display unified diffs without modifying files on disk",
    ),
    yes: bool = typer.Option(
        False,
        "--yes",
        "-y",
        help="Apply all recommended fixes without interactive confirmation (risky)",
    ),
    include_tests: bool = typer.Option(
        False,
        "--include-tests",
        help="Include test and fixture files when applying automated fixes",
    ),
    list_supported: bool = typer.Option(
        False,
        "--list-supported",
        help="List rule IDs and code shapes supported by deterministic verified fixes and exit",
    ),
    debug: bool = typer.Option(
        False,
        "--debug",
        help="Show full traceback when an unexpected internal error occurs (or set CRY_DEBUG=1).",
    ),
) -> None:
    """Interactively preview unified diffs and remediate security flaws in code."""
    _ = debug
    target_val = str(_unwrap_param(target, "."))
    report_val = _unwrap_param(report, None)
    dry_run_val = bool(_unwrap_param(dry_run, False))
    yes_val = bool(_unwrap_param(yes, False))
    include_tests_val = bool(_unwrap_param(include_tests, False))
    list_supported_val = bool(_unwrap_param(list_supported, False))

    exit_code = run_fix(
        target=target_val,
        report_path=report_val,
        dry_run=dry_run_val,
        yes=yes_val,
        include_tests=include_tests_val,
        list_supported=list_supported_val,
        console=console,
    )
    raise typer.Exit(code=exit_code)


@app.command(name="pr-comment")
def pr_comment(
    report: Path | None = typer.Option(
        None,
        "--report",
        "-r",
        help="Path to scan JSON report (default: report.json, cry_report.json)",
    ),
    pr: int | None = typer.Option(
        None,
        "--pr",
        help="Pull request number (defaults to auto-detection from GITHUB_REF or GITHUB_EVENT_PATH)",
    ),
    repo: str | None = typer.Option(
        None,
        "--repo",
        help="Target GitHub repository as 'owner/repo' (defaults to GITHUB_REPOSITORY)",
    ),
    token: str | None = typer.Option(
        None,
        "--token",
        help="GitHub Personal Access Token or workflow GITHUB_TOKEN (defaults to GITHUB_TOKEN env var)",
    ),
) -> None:
    """Post or update a sticky security audit verdict comment on a GitHub Pull Request."""
    report_val = _unwrap_param(report, None)
    pr_val = _unwrap_param(pr, None)
    repo_val = _unwrap_param(repo, None)
    token_val = _unwrap_param(token, None)

    exit_code = run_pr_comment(
        report_path=report_val,
        pr_number=pr_val,
        repo=repo_val,
        token=token_val,
        console=console,
    )
    raise typer.Exit(code=exit_code)


rules_app = typer.Typer(
    name="rules",
    help="Inspect and test declarative security rules catalog.",
    no_args_is_help=False,
)
app.add_typer(rules_app, name="rules")


@rules_app.callback(invoke_without_command=True)
def rules_callback(
    ctx: typer.Context,
    category: str | None = typer.Option(
        None,
        "--category",
        "-c",
        help="Filter by category (e.g. SECRET_EXPOSURE, INJECTION)",
    ),
    count: bool = typer.Option(
        False,
        "--count",
        help="Print the total number of rules in active catalog and exit",
    ),
) -> None:
    """Inspect and test declarative security rules catalog. Defaults to listing active rules."""
    category_val = _unwrap_param(category, None)
    count_val = _unwrap_param(count, False)
    if ctx.invoked_subcommand is None:
        list_rules(category=category_val, count=count_val)


@rules_app.command("list")
def list_rules(
    category: str | None = typer.Option(
        None,
        "--category",
        "-c",
        help="Filter by category (e.g. SECRET_EXPOSURE, INJECTION)",
    ),
    count: bool = typer.Option(
        False,
        "--count",
        help="Print the total number of rules in active catalog and exit",
    ),
) -> None:
    """List all loaded security rules from catalog and workspace configuration."""
    category_val = _unwrap_param(category, None)
    count_val = _unwrap_param(count, False)
    run_list_rules(category=category_val, console=console, count_only=count_val)


@rules_app.command("test")
def test_rules() -> None:
    """Test all loaded rules for valid regex compilation and test sample matches."""
    run_test_rules(console)


__all__ = [
    "BANNER",
    "_probe_provider_models",
    "app",
    "check",
    "configure_wizard",
    "eval_command",
    "fix",
    "full",
    "guide",
    "interactive_menu",
    "is_git_repository_url",
    "is_http_url",
    "list_rules",
    "net",
    "pr_comment",
    "print_banner",
    "rules_app",
    "rules_callback",
    "scan",
    "test_rules",
    "version",
]

if __name__ == "__main__":
    app()
