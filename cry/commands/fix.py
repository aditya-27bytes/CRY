"""Automated and interactive code remediation command for CRY findings."""

from __future__ import annotations

import ast
import difflib
import json
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm
from rich.syntax import Syntax

from cry.baseline import filter_baseline_findings
from cry.exclusions import is_test_or_fixture_file
from cry.fingerprints import normalize_code_snippet
from cry.models import Finding, TriagedFinding, VerdictReport
from cry.scanners.sast import scan_file as sast_scan_file
from cry.scanners.secrets import scan_file as secrets_scan_file
from cry.suppressions import apply_inline_suppressions


def _verify_syntax_or_structure(file_path: Path, content: str) -> tuple[bool, str | None]:
    """Verify that modified file content can be parsed without syntax errors."""
    suffix = file_path.suffix.lower()

    if suffix == ".py":
        try:
            ast.parse(content, filename=str(file_path))
            return True, None
        except SyntaxError as e:
            return False, f"Python SyntaxError: {e.msg} at line {e.lineno}"
        except Exception as e:
            return False, str(e)

    if suffix == ".json":
        try:
            json.loads(content)
            return True, None
        except json.JSONDecodeError as e:
            return False, f"JSON parse error: {e}"

    return True, None


def _format_unified_diff(
    original_lines: list[str],
    new_lines: list[str],
    file_path: str,
) -> str:
    """Generate a clean unified diff string."""
    diff_generator = difflib.unified_diff(
        original_lines,
        new_lines,
        fromfile=f"a/{file_path}",
        tofile=f"b/{file_path}",
        lineterm="",
    )
    return "\n".join(diff_generator)


def run_fix(
    target: str = ".",
    report_path: Path | None = None,
    dry_run: bool = False,
    yes: bool = False,
    include_tests: bool = False,
    console: Console | None = None,
) -> int:
    """Execute 'cry fix' command with pre-verification, unified diff, rollback, and boundary checks."""
    c = console or Console()
    target_path = Path(target).resolve()
    project_root = target_path if target_path.is_dir() else target_path.parent

    # 1. Resolve findings to evaluate
    findings_to_fix: list[tuple[Finding, str]] = []

    if report_path and report_path.is_file():
        try:
            report_data = json.loads(report_path.read_text(encoding="utf-8"))
            report = VerdictReport.model_validate(report_data)
            all_triaged: list[TriagedFinding] = (
                report.blockers + report.warnings + report.likely_false_positives
            )
            for tf in all_triaged:
                f = tf.finding
                if f.is_suppressed or f.is_baselined:
                    continue
                resolved_f = (project_root / (f.file_path or "")).resolve()
                if not include_tests and is_test_or_fixture_file(resolved_f, project_root):
                    continue
                replacement = tf.suggested_replacement_code or f.suggested_fix
                if replacement and f.file_path and f.line_start:
                    findings_to_fix.append((f, replacement))
        except Exception as e:
            c.print(f"[bold red]Error parsing report JSON from '{report_path}':[/bold red] {e}")
            return 3
    else:
        # Run local offline scan to discover fixable findings
        with c.status("[bold cyan]Scanning for fixable security findings...[/bold cyan]"):
            raw_findings: list[Finding] = []
            if target_path.is_file():
                raw_findings.extend(secrets_scan_file(target_path, project_root))
                raw_findings.extend(sast_scan_file(target_path, project_root))
            else:
                from cry.scanners.sast import scan_directory as sast_scan_dir
                from cry.scanners.secrets import scan_directory as secrets_scan_dir

                raw_findings.extend(secrets_scan_dir(target_path, 5))
                raw_findings.extend(sast_scan_dir(target_path, 5))

            # Apply inline suppressions so suppressed code is not queued for fixing
            apply_inline_suppressions(raw_findings, base_dir=project_root)

            # Apply baseline filtering if baseline exists
            default_baseline = project_root / ".cry-baseline.json"
            if default_baseline.exists():
                raw_findings, _, _, _ = filter_baseline_findings(raw_findings, default_baseline)

            # Filter out test/fixture files unless explicitly requested or target is a specific test file
            is_single_test_target = target_path.is_file() and is_test_or_fixture_file(
                target_path, project_root
            )

            for f in raw_findings:
                if f.is_suppressed or f.is_baselined:
                    continue
                if f.file_path and f.line_start and f.suggested_fix:
                    f_file = (project_root / f.file_path).resolve()
                    if (
                        not include_tests
                        and not is_single_test_target
                        and is_test_or_fixture_file(f_file, project_root)
                    ):
                        continue
                    findings_to_fix.append((f, f.suggested_fix))

    if not findings_to_fix:
        c.print("  [bold green]✔ No findings with automated fixes available.[/bold green]")
        return 0

    c.print("\n[bold cyan]CRY Automated Remediation Engine[/bold cyan]")
    c.print(
        f"Discovered [yellow]{len(findings_to_fix)}[/yellow] finding(s) with suggested code replacements.\n"
    )

    if yes and not dry_run:
        c.print(
            "[bold yellow]⚠ CAUTION:[/bold yellow] [yellow]--yes flag active. Applying all fixes without interactive prompts.[/yellow]\n"
        )

    applied_count = 0
    skipped_count = 0

    for i, (f, replacement) in enumerate(findings_to_fix, 1):
        rel_path = f.file_path or ""
        resolved_file = (project_root / rel_path).resolve()

        c.print(
            f"[bold]Finding {i}/{len(findings_to_fix)}: [red]{f.title}[/red] ({f.rule_id})[/bold]"
        )
        c.print(f"[dim]Target: {rel_path}:{f.line_start}[/dim]")

        # 2. Safety Check 1: Boundary check
        try:
            if not resolved_file.is_relative_to(project_root):
                c.print(
                    f"  [bold red]✖ Refused:[/bold red] File '{resolved_file}' is outside project root '{project_root}'. Skipping.\n"
                )
                skipped_count += 1
                continue
        except AttributeError:
            # Fallback for Python versions or paths on different drives
            try:
                resolved_file.relative_to(project_root)
            except ValueError:
                c.print(
                    f"  [bold red]✖ Refused:[/bold red] File '{resolved_file}' is outside project root '{project_root}'. Skipping.\n"
                )
                skipped_count += 1
                continue

        if not resolved_file.is_file():
            c.print(
                f"  [bold yellow]⚠ Warning:[/bold yellow] File '{resolved_file}' not found on disk. Skipping.\n"
            )
            skipped_count += 1
            continue

        # 3. Read original file
        try:
            original_content = resolved_file.read_text(encoding="utf-8")
        except OSError as e:
            c.print(
                f"  [bold red]Error reading file '{resolved_file}':[/bold red] {e}. Skipping.\n"
            )
            skipped_count += 1
            continue

        original_lines = original_content.splitlines(keepends=True)
        start_idx = max(0, (f.line_start or 1) - 1)
        end_idx = min(len(original_lines), f.line_end or f.line_start or 1)

        # 4. Safety Check 2: Pre-application code line verification
        target_slice = "".join(original_lines[start_idx:end_idx])
        if f.code_snippet:
            norm_target = normalize_code_snippet(target_slice)
            norm_snippet = normalize_code_snippet(f.code_snippet)
            if norm_target != norm_snippet:
                c.print(
                    f"  [bold yellow]✖ Refused to apply fix:[/bold yellow] Code at {rel_path}:{f.line_start} "
                    "has changed since the scan was performed. Skipping.\n"
                )
                skipped_count += 1
                continue

        # 5. Generate indentation-preserved replacement
        orig_line = original_lines[start_idx] if start_idx < len(original_lines) else ""
        indent = orig_line[: len(orig_line) - len(orig_line.lstrip())]

        replacement_lines = []
        for repl_line in replacement.splitlines():
            # If replacement doesn't start with whitespace, apply original indentation
            if indent and not repl_line.startswith((" ", "\t")):
                replacement_lines.append(f"{indent}{repl_line}\n")
            else:
                replacement_lines.append(f"{repl_line}\n")

        new_lines = original_lines[:start_idx] + replacement_lines + original_lines[end_idx:]
        new_content = "".join(new_lines)

        # 6. Display unified diff
        diff_text = _format_unified_diff(original_lines, new_lines, rel_path)
        if diff_text:
            c.print(
                Panel(
                    Syntax(diff_text, "diff", theme="monokai", line_numbers=True),
                    title=f"Unified Diff: {rel_path}",
                    border_style="cyan",
                )
            )
        else:
            c.print("  [dim]No line changes resulting from replacement. Skipping.[/dim]\n")
            continue

        # 7. Dry run check
        if dry_run:
            c.print("  [dim][Dry Run] Diff displayed; changes not written to disk.[/dim]\n")
            continue

        # 8. Interactive confirmation
        if not yes:
            confirmed = Confirm.ask(f"Apply this fix to [cyan]{rel_path}[/cyan]?", default=True)
            if not confirmed:
                c.print("  [dim]Skipped by user.[/dim]\n")
                skipped_count += 1
                continue

        # 9. Apply changes
        try:
            resolved_file.write_text(new_content, encoding="utf-8")
        except OSError as e:
            c.print(f"  [bold red]Failed writing file '{resolved_file}':[/bold red] {e}\n")
            skipped_count += 1
            continue

        # 10. Safety Check 3: Post-application syntax check & rollback
        valid_syntax, syntax_err = _verify_syntax_or_structure(resolved_file, new_content)
        if not valid_syntax:
            # Immediate rollback
            resolved_file.write_text(original_content, encoding="utf-8")
            c.print(
                f"  [bold red]⚠ Rollback:[/bold red] Fix introduced syntax/parse error ({syntax_err}). "
                f"Reverted changes to [cyan]{rel_path}[/cyan].\n"
            )
            skipped_count += 1
            continue

        c.print(
            f"  [bold green]✔ Successfully applied fix to {rel_path}:{f.line_start}[/bold green]\n"
        )
        applied_count += 1

    if dry_run:
        c.print(
            f"[bold cyan]Dry run complete:[/bold cyan] {len(findings_to_fix)} potential fix(es) inspected."
        )
    else:
        c.print(
            f"[bold cyan]Fix session complete:[/bold cyan] [green]{applied_count} applied[/green], [yellow]{skipped_count} skipped/refused[/yellow]."
        )

    return 0
