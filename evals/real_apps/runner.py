"""Real-application benchmark runner and regression snapshot for CRY.

Clones target open-source applications pinned to immutable commit hashes,
runs CRY's offline scanner suite against them, validates output against
regression snapshots, evaluates detection recall against independent ground truth,
and outputs diffs without leaking local absolute paths or usernames.
"""

from __future__ import annotations

import getpass
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from cry.exclusions import (
    ExclusionStats,
    is_build_or_task_file,
    is_documentation_file,
    is_test_or_fixture_file,
)
from cry.scanners.network import scan_network_code_patterns
from cry.scanners.sast import scan_directory as scan_sast
from cry.scanners.secrets import scan_directory as scan_secrets
from cry.triage.engine import TriageEngine

console = Console()
MANIFEST_PATH = Path(__file__).resolve().parent / "manifest.json"


def sanitize_display_path(p: str | Path | None) -> str:
    """Sanitize paths to eliminate Windows drive letters, user home directories, and usernames."""
    if not p:
        return ""
    s = str(p).replace("\\", "/")
    # Remove Windows drive letter
    if len(s) >= 2 and s[1] == ":":
        s = s[2:]
    # Redact environment username
    try:
        user = getpass.getuser()
        if user:
            s = s.replace(user, "user")
    except Exception:
        pass
    # Strip common absolute directory prefixes
    for prefix in ("/Users/", "/home/", "Users/", "home/"):
        if prefix in s:
            idx = s.find(prefix)
            sub = s[idx + len(prefix) :]
            parts = sub.split("/", 1)
            s = s[:idx] + (parts[1] if len(parts) > 1 else "")
    for temp_prefix in ("/AppData/Local/Temp/", "/tmp/"):
        if temp_prefix in s:
            s = s[s.find(temp_prefix) + len(temp_prefix) :]
    return s.strip("/")


def norm_path(p: str | None) -> str:
    """Normalize file path to forward slashes with leading/trailing whitespace and slashes stripped."""
    return (p or "").replace("\\", "/").strip("/")


def load_real_apps_manifest(path: Path | None = None) -> dict[str, Any]:
    """Load the real-apps benchmark manifest."""
    m_path = path or MANIFEST_PATH
    if not m_path.is_file():
        raise FileNotFoundError(f"Real-apps benchmark manifest not found at: {m_path}")
    with open(m_path, encoding="utf-8") as f:
        data: dict[str, Any] = json.load(f)
    return data


def resolve_target_dir(
    target_config: dict[str, Any],
    cache_dir: Path | None = None,
) -> Path:
    """Locate local cache of the target repository or clone and checkout pinned commit."""
    repo_name: str = (
        str(target_config.get("name", "app")).lower().replace(" ", "_").replace("owasp_", "")
    )
    pinned_commit: str = str(target_config.get("pinned_commit", ""))
    repo_url: str = str(target_config.get("repo_url", ""))

    candidates: list[Path] = []
    if cache_dir:
        candidates.append(cache_dir / repo_name)
    candidates.append(Path(tempfile.gettempdir()) / repo_name)
    candidates.append(Path.cwd() / ".cache" / repo_name)
    candidates.append(Path(__file__).resolve().parent / "cache" / repo_name)

    for cand in candidates:
        cand_path: Path = Path(cand)
        if cand_path.is_dir() and (cand_path / ".git").is_dir():
            try:
                res = subprocess.run(
                    ["git", "rev-parse", "HEAD"],
                    cwd=cand_path,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                head_commit = res.stdout.strip()
                if head_commit.startswith(pinned_commit[:7]) or pinned_commit.startswith(
                    head_commit[:7]
                ):
                    return Path(cand_path)
                co = subprocess.run(
                    ["git", "checkout", pinned_commit],
                    cwd=cand_path,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if co.returncode == 0:
                    return Path(cand_path)
            except Exception:
                pass

    dest_dir: Path = (
        (cache_dir / repo_name) if cache_dir else (Path(tempfile.gettempdir()) / repo_name)
    )

    if dest_dir.exists():
        shutil.rmtree(dest_dir, ignore_errors=True)

    dest_dir.parent.mkdir(parents=True, exist_ok=True)

    console.print(
        f"[bold cyan]Cloning {target_config['name']} (pinned commit: {pinned_commit[:8]})...[/bold cyan]"
    )

    clone_res = subprocess.run(
        ["git", "clone", repo_url, str(dest_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    if clone_res.returncode != 0:
        err_msg = clone_res.stderr.strip() or clone_res.stdout.strip()
        console.print(
            Panel(
                f"[bold red]Git clone failed for {target_config['name']}:[/bold red]\n{err_msg}",
                border_style="red",
            )
        )
        raise RuntimeError(f"Failed to clone {repo_url}: {err_msg}")

    co_res = subprocess.run(
        ["git", "checkout", pinned_commit],
        cwd=dest_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    if co_res.returncode != 0:
        err_msg = co_res.stderr.strip() or co_res.stdout.strip()
        console.print(
            Panel(
                f"[bold red]Failed to checkout pinned commit {pinned_commit}:[/bold red]\n{err_msg}",
                border_style="red",
            )
        )
        raise RuntimeError(f"Failed to checkout commit {pinned_commit}: {err_msg}")

    return Path(dest_dir)


def evaluate_ground_truth(
    ground_truth_list: list[dict[str, Any]],
    actual_blockers: list[Any],
    actual_warnings: list[Any],
    target_dir: Path,
) -> dict[str, Any]:
    """Compare detected findings against independent ground-truth vulnerability specifications."""
    all_findings = [b.finding for b in actual_blockers] + [w.finding for w in actual_warnings]

    known_bugs_found: list[dict[str, Any]] = []
    known_bugs_missed: list[dict[str, Any]] = []
    unconfirmed_items: list[dict[str, Any]] = []
    matched_finding_ids: set[str] = set()

    for item in ground_truth_list:
        gt_file = norm_path(item.get("file", ""))
        gt_cwe = item.get("cwe_id", "")
        gt_lstart = int(item.get("line_start", 1))
        gt_lend = int(item.get("line_end", 999999))
        gt_status = item.get("status", "confirmed")

        matched_finding = None
        for f in all_findings:
            f_path = norm_path(f.file_path)
            if gt_file and (gt_file in f_path or f_path in gt_file):
                # Match on exact CWE or overlapping line ranges
                f_line = f.line_start or 0
                if f.cwe_id == gt_cwe or (gt_lstart <= f_line <= gt_lend):
                    if not matched_finding:
                        matched_finding = f
                    matched_finding_ids.add(f.id)

        if matched_finding:
            found_entry = dict(item)
            found_entry["detected_as"] = {
                "title": matched_finding.title,
                "file": norm_path(matched_finding.file_path),
                "line": matched_finding.line_start,
                "cwe": matched_finding.cwe_id,
            }
            known_bugs_found.append(found_entry)
        else:
            if gt_status == "confirmed":
                known_bugs_missed.append(dict(item))
            else:
                unconfirmed_items.append(dict(item))

    # Identify findings needing review vs downgraded findings in test/build fixtures
    other_findings_needing_review: list[dict[str, Any]] = []
    downgraded_or_excluded_findings: list[dict[str, Any]] = []

    for f in all_findings:
        f_norm = norm_path(f.file_path)
        is_fixture = (
            is_test_or_fixture_file(f_norm, target_dir)
            or is_build_or_task_file(f_norm)
            or is_documentation_file(f_norm)
            or "tutorial" in f_norm.lower()
        )
        if is_fixture:
            downgraded_or_excluded_findings.append(
                {
                    "title": f.title,
                    "file": f_norm,
                    "line": f.line_start,
                    "cwe": f.cwe_id,
                }
            )
        elif f.id not in matched_finding_ids:
            other_findings_needing_review.append(
                {
                    "title": f.title,
                    "file": f_norm,
                    "line": f.line_start,
                    "cwe": f.cwe_id,
                }
            )

    confirmed_count = len(known_bugs_found) + len(known_bugs_missed)
    recall_rate = (len(known_bugs_found) / confirmed_count) if confirmed_count > 0 else 0.0

    return {
        "confirmed_count": confirmed_count,
        "found_count": len(known_bugs_found),
        "missed_count": len(known_bugs_missed),
        "recall_percent": round(recall_rate * 100, 2),
        "known_bugs_found": known_bugs_found,
        "known_bugs_missed": known_bugs_missed,
        "other_findings_needing_review": other_findings_needing_review,
        "downgraded_or_excluded_findings": downgraded_or_excluded_findings,
        "unconfirmed_items": unconfirmed_items,
    }


def evaluate_real_app(
    target_config: dict[str, Any],
    target_dir: Path,
) -> dict[str, Any]:
    """Execute offline scan on target, verify regression snapshot, and compute ground-truth recall."""
    exclusion_stats = ExclusionStats()

    # 1. Run offline scanners
    secrets = scan_secrets(target_dir, stats=exclusion_stats, include_tests_and_docs=False)
    sast = scan_sast(target_dir, stats=exclusion_stats, include_tests_and_docs=False)
    net = scan_network_code_patterns(
        target_dir, stats=exclusion_stats, include_tests_and_docs=False
    )
    raw_findings = secrets + sast + net

    # 2. Run offline heuristic triage
    triage = TriageEngine()
    report = triage._heuristic_fallback(raw_findings, target_dir, include_tests_and_docs=False)

    actual_blockers = report.blockers
    actual_warnings = report.warnings

    # Group findings by normalized relative file path
    actual_blocker_map: dict[str, list[Any]] = {}
    for b in actual_blockers:
        np = norm_path(b.finding.file_path)
        actual_blocker_map.setdefault(np, []).append(b.finding)

    actual_warning_map: dict[str, list[Any]] = {}
    for w in actual_warnings:
        np = norm_path(w.finding.file_path)
        actual_warning_map.setdefault(np, []).append(w.finding)

    # 3. Verify regression snapshot (invariance check ensuring current output does not regress)
    reg_snap = target_config.get("regression_snapshot", target_config)
    expected_totals = reg_snap.get("expected_totals", target_config.get("expected_totals", {}))
    diffs: list[str] = []

    for exp_bf in reg_snap.get("expected_blocker_files", []):
        norm_exp = norm_path(exp_bf)
        matched = any(norm_exp in path for path in actual_blocker_map)
        if not matched:
            diffs.append(
                f"MISSING BLOCKER FILE: Expected blocker in '{exp_bf}', but none was found."
            )

    for exp_wf in reg_snap.get("expected_warning_files", []):
        norm_exp = norm_path(exp_wf)
        matched = any(norm_exp in path for path in actual_warning_map)
        if not matched:
            diffs.append(
                f"MISSING WARNING FILE: Expected warning in '{exp_wf}', but none was found."
            )

    for clean_f in reg_snap.get("expected_clean_files", []):
        norm_clean = norm_path(clean_f)
        b_hits = [p for p in actual_blocker_map if norm_clean in p]
        w_hits = [p for p in actual_warning_map if norm_clean in p]
        if b_hits:
            diffs.append(
                f"UNEXPECTED BLOCKER IN CLEAN FILE: Clean file '{clean_f}' produced blockers: {b_hits}."
            )
        if w_hits:
            diffs.append(
                f"UNEXPECTED WARNING IN CLEAN FILE: Clean file '{clean_f}' produced warnings: {w_hits}."
            )

    if "blockers" in expected_totals and len(actual_blockers) != expected_totals["blockers"]:
        diffs.append(
            f"TOTAL BLOCKERS MISMATCH: Expected {expected_totals['blockers']}, got {len(actual_blockers)}."
        )

    if "warnings" in expected_totals and len(actual_warnings) != expected_totals["warnings"]:
        diffs.append(
            f"TOTAL WARNINGS MISMATCH: Expected {expected_totals['warnings']}, got {len(actual_warnings)}."
        )

    for check in reg_snap.get("finding_checks", []):
        c_path = norm_path(check["file_path"])
        status = check.get("status")
        cwe = check.get("cwe_id")
        min_count = check.get("min_count", 1)

        if status == "BLOCKER":
            matching = [
                f
                for path, flist in actual_blocker_map.items()
                if c_path in path
                for f in flist
                if not cwe or f.cwe_id == cwe
            ]
            if len(matching) < min_count:
                diffs.append(
                    f"DETAILED CHECK FAILED: '{check['file_path']}' expected >= {min_count} {cwe or ''} blockers, got {len(matching)}."
                )
        elif status == "WARNING":
            matching = [
                f
                for path, flist in actual_warning_map.items()
                if c_path in path
                for f in flist
                if not cwe or f.cwe_id == cwe
            ]
            if len(matching) < min_count:
                diffs.append(
                    f"DETAILED CHECK FAILED: '{check['file_path']}' expected >= {min_count} {cwe or ''} warnings, got {len(matching)}."
                )
        elif status == "CLEAN":
            b_hits = [
                f for path, flist in actual_blocker_map.items() if c_path in path for f in flist
            ]
            w_hits = [
                f for path, flist in actual_warning_map.items() if c_path in path for f in flist
            ]
            if b_hits or w_hits:
                diffs.append(
                    f"CLEAN FILE FAILED: '{check['file_path']}' expected 0 findings, got {len(b_hits)} blockers and {len(w_hits)} warnings."
                )

    # 4. Compute independent ground-truth evaluation
    gt_list = target_config.get("ground_truth", [])
    gt_eval = evaluate_ground_truth(gt_list, actual_blockers, actual_warnings, target_dir)

    target_name = target_config["name"]
    short_target = sanitize_display_path(target_name)

    return {
        "name": short_target,
        "pinned_commit": target_config["pinned_commit"],
        "passed": len(diffs) == 0,
        "diffs": diffs,
        "actual_totals": {
            "blockers": len(actual_blockers),
            "warnings": len(actual_warnings),
        },
        "expected_totals": expected_totals,
        "regression_snapshot": {
            "passed": len(diffs) == 0,
            "diffs": diffs,
            "actual_totals": {
                "blockers": len(actual_blockers),
                "warnings": len(actual_warnings),
            },
            "expected_totals": expected_totals,
        },
        "ground_truth_evaluation": gt_eval,
        "blockers": [
            {
                "file": norm_path(b.finding.file_path),
                "line": b.finding.line_start,
                "title": b.finding.title,
                "cwe": b.finding.cwe_id,
            }
            for b in actual_blockers
        ],
        "warnings": [
            {
                "file": norm_path(w.finding.file_path),
                "line": w.finding.line_start,
                "title": w.finding.title,
                "cwe": w.finding.cwe_id,
            }
            for w in actual_warnings
        ],
        "exclusions": exclusion_stats.format_summary(),
    }


def run_real_apps_benchmark(
    manifest_path: Path | None = None,
    cache_dir: Path | None = None,
) -> int:
    """Run real-apps benchmark and report regression snapshot + independent ground-truth recall."""
    manifest = load_real_apps_manifest(manifest_path)
    targets = manifest.get("targets", [])

    console.print(
        Panel.fit(
            f"[bold cyan]CRY Real-Application Benchmark Harness v{manifest.get('version', '0.5.2.1')}[/bold cyan]\n"
            f"[dim]Targets: {len(targets)} pinned open-source application(s)[/dim]",
            border_style="cyan",
        )
    )

    all_passed = True
    results_summary: list[dict[str, Any]] = []

    for target in targets:
        target_name = target["name"]
        console.print(f"\n[bold]Evaluating: [cyan]{target_name}[/cyan][/bold]...")

        try:
            target_dir = resolve_target_dir(target, cache_dir)
        except Exception as e:
            console.print(
                f"[bold red]FATAL: Could not resolve target {target_name}: {e}[/bold red]"
            )
            return 1

        eval_result = evaluate_real_app(target, target_dir)
        results_summary.append(eval_result)

        # 1. Regression Snapshot Table
        reg_table = Table(
            title=f"Regression Snapshot: {target_name} (Output Invariance)",
            border_style="cyan",
        )
        reg_table.add_column("Category", style="bold")
        reg_table.add_column("Actual", style="green")
        reg_table.add_column("Expected Snapshot", style="dim")
        reg_table.add_column("Status", style="bold")

        act_b = eval_result["actual_totals"]["blockers"]
        exp_b = eval_result["expected_totals"].get("blockers", "-")
        b_status = "[green]MATCH[/green]" if act_b == exp_b else "[red]DIFF[/red]"
        reg_table.add_row("Blockers", str(act_b), str(exp_b), b_status)

        act_w = eval_result["actual_totals"]["warnings"]
        exp_w = eval_result["expected_totals"].get("warnings", "-")
        w_status = "[green]MATCH[/green]" if act_w == exp_w else "[red]DIFF[/red]"
        reg_table.add_row("Warnings", str(act_w), str(exp_w), w_status)

        console.print(reg_table)

        if not eval_result["passed"]:
            all_passed = False
            console.print("\n[bold red]Regression Diffs Detected against Manifest:[/bold red]")
            for d in eval_result["diffs"]:
                console.print(f"  [red]• {d}[/red]")
        else:
            console.print(
                f"[dim]✔ Regression snapshot intact ({act_b} blockers, {act_w} warnings).[/dim]"
            )

        # 2. Independent Ground Truth Benchmark Table
        gt = eval_result["ground_truth_evaluation"]
        gt_table = Table(
            title=f"Independent Ground Truth Benchmark: {target_name}",
            border_style="magenta",
        )
        gt_table.add_column("Metric", style="bold")
        gt_table.add_column("Count / Value", style="bold cyan")
        gt_table.add_column("Details", style="dim")

        gt_table.add_row(
            "Confirmed Ground Truth",
            str(gt["confirmed_count"]),
            "Vulnerabilities confirmed by reading code & tutorials",
        )
        gt_table.add_row(
            "Known Bugs Found",
            str(gt["found_count"]),
            f"Successfully detected by CRY (Recall: {gt['recall_percent']}%)",
        )
        gt_table.add_row(
            "Known Bugs Missed",
            str(gt["missed_count"]),
            "Gaps in current static rules (listed below)",
        )
        gt_table.add_row(
            "Recall (Confirmed)",
            f"{gt['recall_percent']}%",
            "found / (found + missed) over confirmed items",
        )
        gt_table.add_row(
            "Other Findings Needing Review",
            str(len(gt["other_findings_needing_review"])),
            "Findings needing review (not counted as false alarms)",
        )
        gt_table.add_row(
            "Downgraded Findings in Fixtures/Docs",
            str(len(gt["downgraded_or_excluded_findings"])),
            "Non-blocking findings in test files, fixtures, or docs",
        )
        gt_table.add_row(
            "Files Skipped",
            eval_result["exclusions"],
            "Automated vendor, doc, and fixture exclusions",
        )
        gt_table.add_row(
            "Unconfirmed Items",
            str(len(gt["unconfirmed_items"])),
            "Borderline items excluded from recall scoring",
        )

        console.print(gt_table)

        # 3. Print Known Bugs Found
        if gt["known_bugs_found"]:
            console.print("\n[bold green]Known Bugs Found:[/bold green]")
            for b in gt["known_bugs_found"]:
                console.print(
                    f"  [green]✔ {b['id']}: {b['name']} ({b['file']}:{b['line_start']}) [{b['cwe_id']}][/green]"
                )

        # 4. Print Known Bugs Missed
        if gt["known_bugs_missed"]:
            console.print("\n[bold yellow]Known Bugs Missed (Rule Gaps):[/bold yellow]")
            for m in gt["known_bugs_missed"]:
                console.print(
                    f"  [yellow]✘ {m['id']}: {m['name']} ({m['file']}:{m['line_start']}) [{m['cwe_id']}][/yellow]"
                )

        # 5. Print Unconfirmed Items
        if gt["unconfirmed_items"]:
            console.print("\n[dim]Unconfirmed Items (Excluded from Scoring):[/dim]")
            for u in gt["unconfirmed_items"]:
                console.print(
                    f"  [dim]• {u['id']}: {u['name']} ({u['file']}:{u['line_start']}) [{u['cwe_id']}][/dim]"
                )

    # Save results to evals/results/real_apps_nodegoat.json
    results_dir = Path(__file__).resolve().parent.parent / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    out_file = results_dir / "real_apps_nodegoat.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(
            {
                "suite": "real_apps_benchmark",
                "version": manifest.get("version", "0.5.2.1"),
                "results": results_summary,
            },
            f,
            indent=2,
        )
    console.print(
        f"\n[dim]Benchmark results recorded to: [cyan]{sanitize_display_path(out_file)}[/cyan][/dim]"
    )

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(run_real_apps_benchmark())
