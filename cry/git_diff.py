"""Git diff change detection for CRY --changed-only scanning."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from rich.console import Console


def get_changed_files_relative_to_ref(
    target_dir: Path,
    git_ref: str | None = None,
    console: Console | None = None,
) -> list[Path] | None:
    """Identify files modified, staged, or untracked relative to a git ref.

    Returns:
        list of existing Path objects, or None if git diff is unavailable (triggering fallback).
    """
    c = console or Console()

    if not shutil.which("git"):
        c.print(
            "  [bold yellow]⚠ Warning:[/bold yellow] [yellow]Git is not installed or not in PATH. Falling back to full scan.[/yellow]"
        )
        return None

    if not target_dir.is_dir():
        return None

    # 1. Verify target is inside a git repository
    try:
        check_repo = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=str(target_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        if check_repo.returncode != 0:
            c.print(
                f"  [bold yellow]⚠ Warning:[/bold yellow] [yellow]'{target_dir}' is not a Git repository. Falling back to full scan.[/yellow]"
            )
            return None
    except Exception as e:
        c.print(
            f"  [bold yellow]⚠ Warning:[/bold yellow] [yellow]Failed to check Git repository ({e}). Falling back to full scan.[/yellow]"
        )
        return None

    # 2. Determine base comparison ref
    chosen_ref = (git_ref or "").strip()
    if not chosen_ref or chosen_ref == "auto":
        candidates = ["origin/main", "main", "origin/master", "master", "HEAD~1", "HEAD"]
        resolved_ref = None
        for cand in candidates:
            res = subprocess.run(
                ["git", "rev-parse", "--verify", cand],
                cwd=str(target_dir),
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode == 0:
                resolved_ref = cand
                break
        if not resolved_ref:
            c.print(
                "  [bold yellow]⚠ Warning:[/bold yellow] [yellow]Unable to find a valid Git comparison ref (e.g. main or HEAD). Falling back to full scan.[/yellow]"
            )
            return None
        chosen_ref = resolved_ref
    else:
        verify = subprocess.run(
            ["git", "rev-parse", "--verify", chosen_ref],
            cwd=str(target_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        if verify.returncode != 0:
            c.print(
                f"  [bold yellow]⚠ Warning:[/bold yellow] [yellow]Git ref '{chosen_ref}' does not exist. Falling back to full scan.[/yellow]"
            )
            return None

    # 3. Query git diff for committed changes relative to chosen_ref
    changed_paths: set[Path] = set()
    try:
        diff_res = subprocess.run(
            ["git", "diff", "--name-only", "--diff-filter=d", chosen_ref],
            cwd=str(target_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        if diff_res.returncode == 0:
            for line in diff_res.stdout.splitlines():
                line = line.strip()
                if line:
                    full_p = (target_dir / line).resolve()
                    if full_p.is_file():
                        changed_paths.add(full_p)
        else:
            err = diff_res.stderr.strip() or "git diff failed"
            c.print(
                f"  [bold yellow]⚠ Warning:[/bold yellow] [yellow]git diff against '{chosen_ref}' failed ({err}). Falling back to full scan.[/yellow]"
            )
            return None

        # 4. Also include uncommitted staged and untracked files
        status_res = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(target_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        if status_res.returncode == 0:
            for line in status_res.stdout.splitlines():
                if len(line) >= 4:
                    status_code = line[:2]
                    rel = line[3:].strip().strip('"')
                    # Ignore deleted files (D)
                    if "D" in status_code:
                        continue
                    full_p = (target_dir / rel).resolve()
                    if full_p.is_file():
                        changed_paths.add(full_p)

    except Exception as e:
        c.print(
            f"  [bold yellow]⚠ Warning:[/bold yellow] [yellow]Git inspection failed ({e}). Falling back to full scan.[/yellow]"
        )
        return None

    c.print(
        f"  [bold cyan]Git Diff Filter:[/bold cyan] Scanning {len(changed_paths)} changed/staged file(s) relative to [yellow]{chosen_ref}[/yellow]."
    )
    return sorted(changed_paths)
