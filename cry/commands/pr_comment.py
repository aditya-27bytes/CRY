"""PR comment command for posting and updating sticky security verdicts on GitHub PRs."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import httpx
from rich.console import Console

from cry import __version__
from cry.models import Verdict, VerdictReport
from cry.reporters.sarif import _mask_snippet_secrets

PR_COMMENT_MARKER = "<!-- cry-pr-comment-marker -->"


def detect_pr_number() -> int | None:
    """Auto-detect pull request number from GitHub Actions environment."""
    # 1. Direct explicit environment variable
    env_pr = os.environ.get("CRY_PR_NUMBER") or os.environ.get("PR_NUMBER")
    if env_pr and env_pr.isdigit():
        return int(env_pr)

    # 2. Inspect GITHUB_REF (e.g. refs/pull/42/merge or refs/pull/42/head)
    ref = os.environ.get("GITHUB_REF", "")
    ref_match = re.search(r"refs/pull/(\d+)/", ref)
    if ref_match:
        return int(ref_match.group(1))

    # 3. Inspect GITHUB_EVENT_PATH payload
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if event_path and Path(event_path).is_file():
        try:
            event_data = json.loads(Path(event_path).read_text(encoding="utf-8"))
            if "pull_request" in event_data and "number" in event_data["pull_request"]:
                return int(event_data["pull_request"]["number"])
            if "issue" in event_data and "number" in event_data["issue"]:
                return int(event_data["issue"]["number"])
            if "number" in event_data:
                return int(event_data["number"])
        except Exception:
            pass

    return None


def detect_repository() -> str | None:
    """Auto-detect repository name (owner/repo) from environment."""
    return os.environ.get("GITHUB_REPOSITORY") or os.environ.get("CRY_REPO")


def detect_github_token() -> str | None:
    """Auto-detect GitHub authentication token from environment."""
    return (
        os.environ.get("GITHUB_TOKEN")
        or os.environ.get("GH_TOKEN")
        or os.environ.get("CRY_GITHUB_TOKEN")
    )


def build_pr_comment_markdown(
    report: VerdictReport,
    run_url: str | None = None,
    commit_sha: str | None = None,
) -> str:
    """Construct sticky PR comment markdown with summary, counts, masked snippets, and links."""
    # Verdict Header
    if report.verdict == Verdict.SHIP:
        verdict_badge = "🟢 **SAFE TO SHIP**"
        verdict_desc = "No security blockers detected across scanned files."
    elif report.verdict == Verdict.FIX_FIRST:
        verdict_badge = "🟡 **FIX FIRST (Advisory Warnings)**"
        verdict_desc = (
            "Non-blocking warnings detected that should be remediated before production rollout."
        )
    else:
        verdict_badge = "🔴 **DO NOT SHIP (Blockers Detected)**"
        verdict_desc = "Critical production security blockers or active credentials detected."

    blocker_count = len(report.blockers)
    warning_count = len(report.warnings)
    suppressed_count = report.suppressed_count
    baselined_count = report.baselined_count

    blocker_status = "❌ Blocked" if blocker_count > 0 else "✔ Clean"
    warning_status = "⚠️ Needs Review" if warning_count > 0 else "✔ Clean"

    lines: list[str] = [
        PR_COMMENT_MARKER,
        "## 🛡️ CRY Security Audit",
        "",
        f"### Verdict: {verdict_badge}",
        f"> {verdict_desc}",
        "",
        "| Category | Count | Status |",
        "| :--- | :---: | :--- |",
        f"| 🔴 **Blockers** | **{blocker_count}** | {blocker_status} |",
        f"| ⚠️ **Warnings** | **{warning_count}** | {warning_status} |",
        f"| 🛡️ **Inline Suppressed** | **{suppressed_count}** | Tracked |",
        f"| 📦 **Baselined** | **{baselined_count}** | Ignored |",
        "",
    ]

    # Top Blockers details
    if report.blockers:
        lines.append("### 🔴 Top Blockers Requiring Immediate Remediation")
        for i, tf in enumerate(report.blockers[:5], 1):
            f = tf.finding
            loc = f"{f.file_path or 'unknown'}:{f.line_start or 1}"
            rule = f.rule_id or f.cwe_id or "CRY-BLOCKER"
            reason = tf.exploitability_reasoning or tf.plain_english_explanation or f.description
            rec = tf.fix_recommendation or f.fix_hint or "Review and fix vulnerability."

            lines.append(f"#### {i}. {f.title} (`{rule}`)")
            lines.append(f"- **Location**: `{loc}`")
            lines.append(f"- **Reasoning**: {reason}")
            lines.append(f"- **Recommendation**: {rec}")

            if f.code_snippet:
                masked = _mask_snippet_secrets(f.code_snippet, max_len=300)
                lines.append("```")
                lines.append(masked)
                lines.append("```")
            lines.append("")

    elif report.warnings and not report.blockers:
        lines.append("<details><summary>⚠️ View Advisory Warnings (Top 3)</summary>")
        lines.append("")
        for i, tf in enumerate(report.warnings[:3], 1):
            f = tf.finding
            loc = f"{f.file_path or 'unknown'}:{f.line_start or 1}"
            lines.append(f"**{i}. {f.title}** (`{loc}`)")
            lines.append(f"> {tf.plain_english_explanation or f.description}")
            lines.append("")
        lines.append("</details>")
        lines.append("")

    # Footer
    footer_parts = [
        f"Audited by [CRY Security Scanner](https://github.com/aditya-27bytes/CRY) v{__version__}"
    ]
    if commit_sha:
        short_sha = commit_sha[:7]
        footer_parts.append(f"Commit `{short_sha}`")
    if run_url:
        footer_parts.append(f"[View CI Run Details]({run_url})")

    lines.append("---")
    lines.append(" • ".join(footer_parts))

    return "\n".join(lines)


def post_or_update_pr_comment(
    repo: str,
    pr_number: int,
    markdown_body: str,
    token: str,
    console: Console | None = None,
) -> bool:
    """Post new or update existing sticky comment via GitHub REST API.

    Falls back gracefully to $GITHUB_STEP_SUMMARY on HTTP 403 (e.g. fork PRs with read-only tokens).
    """
    c = console or Console()
    base_api = f"https://api.github.com/repos/{repo}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": f"CRY-Security-Scanner/{__version__}",
    }

    step_summary_path = os.environ.get("GITHUB_STEP_SUMMARY")

    def _fallback_step_summary(reason: str) -> bool:
        if step_summary_path:
            try:
                with open(step_summary_path, "a", encoding="utf-8") as f:
                    f.write(f"\n\n{markdown_body}\n")
                c.print(
                    f"  [bold yellow]⚠ Fallback Notice:[/bold yellow] GitHub PR comments API failed ({reason}). "
                    "Successfully appended security verdict to [cyan]$GITHUB_STEP_SUMMARY[/cyan]."
                )
                return True
            except Exception as e:
                c.print(f"  [bold red]Error writing to $GITHUB_STEP_SUMMARY:[/bold red] {e}")
        else:
            c.print(
                f"  [bold yellow]⚠ Warning:[/bold yellow] GitHub PR comments API failed ({reason}) "
                "and $GITHUB_STEP_SUMMARY is not available."
            )
        return False

    try:
        with httpx.Client(timeout=10.0) as client:
            # 1. Check for existing sticky comment with marker
            list_url = f"{base_api}/issues/{pr_number}/comments"
            resp = client.get(list_url, headers=headers)

            if resp.status_code == 403:
                return _fallback_step_summary("HTTP 403 Forbidden - read-only token on fork PR")

            if resp.status_code == 200:
                comments = resp.json()
                existing_comment_id = None
                for comm in comments:
                    if isinstance(comm, dict) and PR_COMMENT_MARKER in comm.get("body", ""):
                        existing_comment_id = comm.get("id")
                        break

                if existing_comment_id:
                    # Update existing comment
                    patch_url = f"{base_api}/issues/comments/{existing_comment_id}"
                    patch_resp = client.patch(
                        patch_url, headers=headers, json={"body": markdown_body}
                    )
                    if patch_resp.status_code in (200, 201):
                        c.print(
                            f"  [bold green]✔ Successfully updated sticky PR comment #{existing_comment_id} on {repo}#{pr_number}[/bold green]"
                        )
                        return True
                    elif patch_resp.status_code == 403:
                        return _fallback_step_summary("HTTP 403 Forbidden on PATCH")
                    else:
                        c.print(
                            f"  [bold red]Failed to update PR comment:[/bold red] HTTP {patch_resp.status_code} - {patch_resp.text}"
                        )
                        return False
                else:
                    # Create new comment
                    post_resp = client.post(list_url, headers=headers, json={"body": markdown_body})
                    if post_resp.status_code in (200, 201):
                        c.print(
                            f"  [bold green]✔ Successfully posted new sticky PR comment to {repo}#{pr_number}[/bold green]"
                        )
                        return True
                    elif post_resp.status_code == 403:
                        return _fallback_step_summary("HTTP 403 Forbidden on POST")
                    else:
                        c.print(
                            f"  [bold red]Failed to post PR comment:[/bold red] HTTP {post_resp.status_code} - {post_resp.text}"
                        )
                        return False
            else:
                return _fallback_step_summary(f"HTTP {resp.status_code} on GET comments")

    except httpx.RequestError as e:
        return _fallback_step_summary(f"Network error: {e}")
    except Exception as e:
        return _fallback_step_summary(f"Unexpected error: {e}")


def run_pr_comment(
    report_path: Path | None = None,
    pr_number: int | None = None,
    repo: str | None = None,
    token: str | None = None,
    console: Console | None = None,
) -> int:
    """Execute 'cry pr-comment' workflow."""
    c = console or Console()

    # 1. Resolve PR number
    pr_num = pr_number or detect_pr_number()
    if not pr_num:
        c.print("[bold red]Error: Pull request number could not be determined.[/bold red]")
        c.print(
            "[dim]Pass --pr <number> or ensure GITHUB_REF / GITHUB_EVENT_PATH is set in CI.[/dim]"
        )
        return 3

    # 2. Resolve Repository
    target_repo = repo or detect_repository()
    if not target_repo:
        c.print("[bold red]Error: GitHub repository could not be determined.[/bold red]")
        c.print("[dim]Pass --repo owner/repo or ensure GITHUB_REPOSITORY is set.[/dim]")
        return 3

    # 3. Resolve Token
    gh_token = token or detect_github_token()
    if not gh_token:
        # Check if step summary fallback is available
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            c.print(
                "  [dim]No GitHub token provided; falling back directly to $GITHUB_STEP_SUMMARY.[/dim]"
            )
        else:
            c.print("[bold red]Error: No GitHub token provided.[/bold red]")
            c.print("[dim]Pass --token <token> or set GITHUB_TOKEN environment variable.[/dim]")
            return 3

    # 4. Resolve Report Data
    report_file = report_path or Path("report.json")
    if not report_file.is_file():
        # Check alternative common names
        for alt in (Path("cry_report.json"), Path(".cry-report.json")):
            if alt.is_file():
                report_file = alt
                break

    if not report_file.is_file():
        c.print(f"[bold red]Error: Scan report file '{report_file}' not found.[/bold red]")
        c.print(
            "[dim]Generate one first with 'cry scan -o report.json' or pass --report <path>.[/dim]"
        )
        return 3

    try:
        report_data = json.loads(report_file.read_text(encoding="utf-8"))
        report = VerdictReport.model_validate(report_data)
    except Exception as e:
        c.print(f"[bold red]Error parsing report JSON from '{report_file}':[/bold red] {e}")
        return 3

    run_url = None
    server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    run_id = os.environ.get("GITHUB_RUN_ID")
    if run_id and target_repo:
        run_url = f"{server_url}/{target_repo}/actions/runs/{run_id}"

    commit_sha = os.environ.get("GITHUB_SHA")

    # 5. Build Markdown & Post/Update
    md = build_pr_comment_markdown(report, run_url=run_url, commit_sha=commit_sha)

    if not gh_token:
        # Direct step summary write
        step_summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if step_summary_path:
            with open(step_summary_path, "a", encoding="utf-8") as f:
                f.write(f"\n\n{md}\n")
            c.print(
                "  [bold green]✔ Appended security verdict to $GITHUB_STEP_SUMMARY.[/bold green]"
            )
            return 0
        return 3

    success = post_or_update_pr_comment(
        repo=target_repo,
        pr_number=pr_num,
        markdown_body=md,
        token=gh_token,
        console=c,
    )

    return 0 if success else 1
