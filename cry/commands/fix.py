"""Automated and interactive code remediation command for CRY findings."""

from __future__ import annotations

import difflib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm
from rich.syntax import Syntax

from cry.baseline import filter_baseline_findings
from cry.exclusions import is_test_or_fixture_file
from cry.fingerprints import normalize_code_snippet
from cry.models import Finding, TriagedFinding, VerdictReport
from cry.remediation import (
    check_js_required_imports,
    collect_matching_scanner_findings,
    format_supported_verified_fixes,
    is_known_generic_example,
    prepare_and_validate_python_patch,
    validate_patched_file_syntax,
)
from cry.scanners.sast import scan_file as sast_scan_file
from cry.scanners.secrets import scan_file as secrets_scan_file
from cry.suppressions import apply_inline_suppressions


@dataclass
class _FixCandidate:
    """Normalized remediation candidate resolved from scan or VerdictReport."""

    finding: Finding
    replacement: str | None
    kind: Literal["verified", "ai", "example"]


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


def _is_within_root(resolved_file: Path, project_root: Path) -> bool:
    """Return True strictly when resolved_file resides inside project_root."""
    try:
        return resolved_file.is_relative_to(project_root)
    except AttributeError:
        try:
            resolved_file.relative_to(project_root)
            return True
        except ValueError:
            return False


def _resolve_candidates(
    target_path: Path,
    project_root: Path,
    report_path: Path | None,
    include_tests: bool,
    c: Console,
) -> tuple[list[_FixCandidate] | None, int]:
    """Collect candidate findings to evaluate from a JSON report or local scan.

    Returns (candidates, exit_code) where candidates is None on fatal error.
    """
    candidates: list[_FixCandidate] = []

    if report_path is not None:
        if not report_path.is_file():
            c.print(f"[bold red]Error: Report file '{report_path}' not found.[/bold red]")
            return None, 3
        try:
            report_data = json.loads(report_path.read_text(encoding="utf-8"))
            report = VerdictReport.model_validate(report_data)
        except Exception as e:
            c.print(f"[bold red]Error parsing report JSON from '{report_path}':[/bold red] {e}")
            return None, 3

        all_triaged: list[TriagedFinding] = (
            report.blockers + report.warnings + report.likely_false_positives
        )
        for tf in all_triaged:
            f = tf.finding
            if f.is_suppressed or f.is_baselined:
                continue
            if not f.file_path or not f.line_start:
                continue

            resolved_f = (project_root / f.file_path).resolve()
            if (
                not include_tests
                and _is_within_root(resolved_f, project_root)
                and is_test_or_fixture_file(resolved_f, project_root)
            ):
                continue

            repl = tf.suggested_replacement_code or f.suggested_fix
            kind: Literal["verified", "ai", "example"]
            if tf.replacement_kind in ("verified", "ai", "example"):
                kind = tf.replacement_kind
            elif tf.suggested_replacement_code is not None:
                # Handcrafted/external report: refuse known static boilerplate examples
                kind = "example" if is_known_generic_example(repl or "") else "ai"
            else:
                kind = f.fix_kind

            if repl:
                candidates.append(_FixCandidate(finding=f, replacement=repl, kind=kind))
        return candidates, 0

    # Local offline scan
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

        apply_inline_suppressions(raw_findings, base_dir=project_root)

        default_baseline = project_root / ".cry-baseline.json"
        if default_baseline.exists():
            raw_findings, _, _, _ = filter_baseline_findings(raw_findings, default_baseline)

        is_single_test_target = target_path.is_file() and is_test_or_fixture_file(
            target_path, project_root
        )

        # Deduplicate overlapping rules matching the same (file_path, line_start),
        # preferring verified context fixes over example snippets.
        dedup_by_loc: dict[tuple[str, int], _FixCandidate] = {}
        for f in raw_findings:
            if f.is_suppressed or f.is_baselined:
                continue
            if not f.file_path or not f.line_start:
                continue
            f_file = (project_root / f.file_path).resolve()
            if (
                not include_tests
                and not is_single_test_target
                and is_test_or_fixture_file(f_file, project_root)
            ):
                continue
            if f.suggested_fix or f.fix_hint:
                cand = _FixCandidate(
                    finding=f,
                    replacement=f.suggested_fix,
                    kind=f.fix_kind if f.suggested_fix else "example",
                )
                loc_key = (f.file_path, f.line_start)
                existing = dedup_by_loc.get(loc_key)
                if existing is None or (cand.kind == "verified" and existing.kind != "verified"):
                    dedup_by_loc[loc_key] = cand

        candidates.extend(dedup_by_loc.values())

    return candidates, 0


def run_fix(
    target: str = ".",
    report_path: Path | None = None,
    dry_run: bool = False,
    yes: bool = False,
    include_tests: bool = False,
    list_supported: bool = False,
    console: Console | None = None,
) -> int:
    """Execute 'cry fix' with strict distinction between verified fixes and examples."""
    c = console or Console()
    if list_supported:
        c.print(format_supported_verified_fixes(), markup=False, highlight=False, soft_wrap=True)
        return 0

    target_path = Path(target).resolve()
    project_root = target_path if target_path.is_dir() else target_path.parent

    candidates, err_code = _resolve_candidates(
        target_path=target_path,
        project_root=project_root,
        report_path=report_path,
        include_tests=include_tests,
        c=c,
    )
    if candidates is None:
        return err_code

    if not candidates:
        c.print("  [bold green]✔ No findings with automated fixes available.[/bold green]")
        return 0

    c.print("\n[bold cyan]CRY Automated Remediation Engine[/bold cyan]")
    c.print(f"Discovered [yellow]{len(candidates)}[/yellow] finding(s) to evaluate.\n")

    if yes and not dry_run:
        c.print(
            "[bold yellow]⚠ CAUTION:[/bold yellow] [yellow]--yes flag active. Verified fixes will be validated; example-only snippets are never written.[/yellow]\n"
        )

    applied_count = 0
    skipped_count = 0
    file_line_deltas: dict[Path, int] = {}

    for i, item in enumerate(candidates, 1):
        f = item.finding
        replacement = item.replacement
        rel_path = f.file_path or ""
        resolved_file = (project_root / rel_path).resolve()
        prior_delta = file_line_deltas.get(resolved_file, 0)
        eff_line_start = (f.line_start or 1) + prior_delta
        eff_line_end = (f.line_end or f.line_start or 1) + prior_delta

        c.print(f"[bold]Finding {i}/{len(candidates)}: [red]{f.title}[/red] ({f.rule_id})[/bold]")
        c.print(f"[dim]Target: {rel_path}:{eff_line_start}[/dim]")

        # Safety Check 1: Boundary check
        if not _is_within_root(resolved_file, project_root):
            c.print(
                f"  [bold red]✖ Refused:[/bold red] File '{resolved_file}' is outside project root '{project_root}'. Skipping.\n"
            )
            skipped_count += 1
            continue

        # Never apply category (b) generic examples or empty replacements, even with --yes
        if item.kind == "example" or not replacement:
            c.print(
                "  [bold yellow]ℹ Example (not applicable as-is):[/bold yellow] No deterministic context-safe fix exists for this code."
            )
            if replacement:
                c.print(
                    Panel(
                        replacement, title="Example Snippet (Reference Only)", border_style="yellow"
                    )
                )
            elif f.fix_hint:
                c.print(f"  [dim]Guidance: {f.fix_hint}[/dim]")
            c.print("  [dim]Skipped automatically; manual review required.[/dim]\n")
            skipped_count += 1
            continue

        if not resolved_file.is_file():
            c.print(
                f"  [bold yellow]⚠ Warning:[/bold yellow] File '{resolved_file}' not found on disk. Skipping.\n"
            )
            skipped_count += 1
            continue

        # Read original file
        try:
            original_content = resolved_file.read_text(encoding="utf-8")
        except OSError as e:
            c.print(
                f"  [bold red]Error reading file '{resolved_file}':[/bold red] {e}. Skipping.\n"
            )
            skipped_count += 1
            continue

        original_lines = original_content.splitlines(keepends=True)
        start_idx = max(0, eff_line_start - 1)
        end_idx = min(len(original_lines), eff_line_end)

        # Safety Check 2: Pre-application code line verification
        target_slice = "".join(original_lines[start_idx:end_idx])
        if f.code_snippet:
            norm_target = normalize_code_snippet(target_slice)
            norm_snippet = normalize_code_snippet(f.code_snippet)
            if norm_target != norm_snippet:
                c.print(
                    f"  [bold yellow]✖ Refused to apply fix:[/bold yellow] Code at {rel_path}:{eff_line_start} "
                    "has changed since the scan was performed. Skipping.\n"
                )
                skipped_count += 1
                continue

        # Prepare indentation-preserved replacement lines
        orig_line = original_lines[start_idx] if start_idx < len(original_lines) else ""
        indent = orig_line[: len(orig_line) - len(orig_line.lstrip())]

        replacement_lines: list[str] = []
        is_multiline_slice = (end_idx - start_idx) > 1
        for repl_line in replacement.splitlines():
            if indent and (
                (is_multiline_slice and item.kind == "verified")
                or not repl_line.startswith((" ", "\t"))
            ):
                replacement_lines.append(f"{indent}{repl_line}\n" if repl_line else "\n")
            else:
                replacement_lines.append(f"{repl_line}\n")

        candidate_lines = original_lines[:start_idx] + replacement_lines + original_lines[end_idx:]
        suffix = resolved_file.suffix.lower()

        # Pre-write import preparation & validation
        final_content = "".join(candidate_lines)
        added_imports: list[str] = []
        python_post_write_err: str | None = None

        if suffix == ".py":
            prepared_content, py_outcome = prepare_and_validate_python_patch(
                original_content=original_content,
                patched_lines=candidate_lines,
                orig_start_line=start_idx + 1,
                orig_end_line=max(start_idx + 1, end_idx),
                repl_line_count=len(replacement_lines),
                file_path=resolved_file,
            )
            if not py_outcome.ok:
                if py_outcome.missing_imports:
                    c.print(f"  [bold red]✖ Refused:[/bold red] {py_outcome.error} Skipping.\n")
                    skipped_count += 1
                    continue
                # Defer syntax / undefined-name failures to post-write verification & rollback
                python_post_write_err = py_outcome.error
            else:
                final_content = prepared_content
                added_imports = py_outcome.added_imports
        elif suffix in {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}:
            js_imp = check_js_required_imports(original_content, replacement)
            if not js_imp.ok:
                c.print(f"  [bold red]✖ Refused:[/bold red] {js_imp.error} Skipping.\n")
                skipped_count += 1
                continue

        final_lines = final_content.splitlines(keepends=True)

        # Display unified diff
        diff_text = _format_unified_diff(original_lines, final_lines, rel_path)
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
            skipped_count += 1
            continue

        if added_imports:
            c.print(f"  [dim]ℹ Added required stdlib import(s): {', '.join(added_imports)}[/dim]")

        # Dry run check
        if dry_run:
            if python_post_write_err:
                c.print(f"  [bold yellow]⚠ Dry Run Warning:[/bold yellow] {python_post_write_err}")
            c.print("  [dim][Dry Run] Diff displayed; changes not written to disk.[/dim]\n")
            continue

        # Interactive confirmation
        if not yes:
            confirmed = Confirm.ask(f"Apply this fix to [cyan]{rel_path}[/cyan]?", default=True)
            if not confirmed:
                c.print("  [dim]Skipped by user.[/dim]\n")
                skipped_count += 1
                continue

        # Capture scanner findings BEFORE writing patch
        before_findings = collect_matching_scanner_findings(
            resolved_file, project_root, tool_name=f.tool
        )
        before_fps = {bf.fingerprint for bf in before_findings}

        # Apply changes to disk
        try:
            resolved_file.write_text(final_content, encoding="utf-8")
        except OSError as e:
            c.print(f"  [bold red]Failed writing file '{resolved_file}':[/bold red] {e}\n")
            skipped_count += 1
            continue

        # Safety Check 3: Post-application syntax, AST scope, and node --check verification
        if suffix == ".py" and python_post_write_err is not None:
            resolved_file.write_text(original_content, encoding="utf-8")
            c.print(
                f"  [bold red]⚠ Rollback (Refused):[/bold red] {python_post_write_err}. "
                f"Reverted changes to [cyan]{rel_path}[/cyan].\n",
                soft_wrap=True,
            )
            skipped_count += 1
            continue

        syntax_outcome = validate_patched_file_syntax(resolved_file, final_content)
        for warn_msg in syntax_outcome.warnings:
            c.print(f"  [bold yellow]⚠ Warning:[/bold yellow] {warn_msg}", soft_wrap=True)

        if not syntax_outcome.ok:
            resolved_file.write_text(original_content, encoding="utf-8")
            c.print(
                f"  [bold red]⚠ Rollback:[/bold red] Fix introduced syntax/parse error ({syntax_outcome.error}). "
                f"Reverted changes to [cyan]{rel_path}[/cyan].\n",
                soft_wrap=True,
            )
            skipped_count += 1
            continue

        # Safety Check 4: Post-patch re-scan using the matching scanner
        after_findings = collect_matching_scanner_findings(
            resolved_file, project_root, tool_name=f.tool
        )
        after_fps = {af.fingerprint for af in after_findings}
        new_findings = [af for af in after_findings if af.fingerprint not in before_fps]

        if new_findings:
            new_titles = ", ".join(f"{nf.rule_id} ({nf.title})" for nf in new_findings)
            resolved_file.write_text(original_content, encoding="utf-8")
            c.print(
                f"  [bold red]⚠ Rollback:[/bold red] Replacement introduced new finding(s): {new_titles}. "
                f"Reverted changes to [cyan]{rel_path}[/cyan].\n",
                soft_wrap=True,
            )
            skipped_count += 1
            continue

        shift = len(added_imports)
        patched_range_start = eff_line_start + shift
        patched_range_end = patched_range_start + max(1, len(replacement_lines)) - 1
        orig_still_present = (f.fingerprint in after_fps) or any(
            af.rule_id == f.rule_id
            and patched_range_start <= (af.line_start or 0) <= patched_range_end
            for af in after_findings
        )
        if orig_still_present:
            c.print(
                f"  [bold yellow]⚠ Re-scan:[/bold yellow] Original finding ({f.rule_id}) is still detected; 0 new findings introduced.",
                soft_wrap=True,
            )
        else:
            c.print(
                f"  [bold green]✔ Re-scan:[/bold green] Original finding ({f.rule_id}) resolved; 0 new findings introduced.",
                soft_wrap=True,
            )

        c.print(
            f"  [bold green]✔ Successfully applied fix to {rel_path}:{eff_line_start}[/bold green]\n",
            soft_wrap=True,
        )
        file_line_deltas[resolved_file] = (
            prior_delta + shift + len(replacement_lines) - (end_idx - start_idx)
        )
        applied_count += 1

    if dry_run:
        c.print(f"[bold cyan]Dry run complete:[/bold cyan] {len(candidates)} finding(s) evaluated.")
    else:
        c.print(
            f"[bold cyan]Fix session complete:[/bold cyan] [green]{applied_count} applied[/green], [yellow]{skipped_count} skipped/refused[/yellow]."
        )

    return 0
