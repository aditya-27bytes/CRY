"""Tests for cry pr-comment sticky comment generation, GitHub REST API, and step summary fallback."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from cry.cli import app
from cry.commands.pr_comment import (
    PR_COMMENT_MARKER,
    build_pr_comment_markdown,
    detect_pr_number,
    post_or_update_pr_comment,
)
from cry.models import (
    Category,
    Finding,
    Severity,
    TriagedFinding,
    TriageStatus,
    Verdict,
    VerdictReport,
)

runner = CliRunner()


def _create_sample_report(verdict: Verdict = Verdict.DONT_SHIP) -> VerdictReport:
    """Helper to create a sample report for PR comment tests."""
    f1 = Finding(
        id="f1",
        tool="sast",
        category=Category.INJECTION,
        severity=Severity.HIGH,
        title="SQL Injection Vulnerability",
        description="User input concatenated into raw SQL",
        file_path="src/database.py",
        line_start=34,
        line_end=34,
        code_snippet="query = f'SELECT * FROM users WHERE id={user_input}'",
        rule_id="CRY-SQLI-001",
        cwe_id="CWE-89",
    )
    f2 = Finding(
        id="f2",
        tool="secrets",
        category=Category.SECRET_EXPOSURE,
        severity=Severity.CRITICAL,
        title="Exposed GitHub Token",
        description="Active personal access token committed",
        file_path="src/config.py",
        line_start=12,
        line_end=12,
        code_snippet="token = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456'",
        rule_id="CRY-SECRET-001",
    )

    blockers: list[TriagedFinding] = []
    if verdict == Verdict.DONT_SHIP:
        blockers = [
            TriagedFinding(
                finding=f1,
                status=TriageStatus.CONFIRMED_BLOCKER,
                exploitability_reasoning="Direct SQL injection vector",
                plain_english_explanation="Attacker can extract database tables",
                fix_recommendation="Use parameterized query",
            ),
            TriagedFinding(
                finding=f2,
                status=TriageStatus.CONFIRMED_BLOCKER,
                exploitability_reasoning="Leaked credentials allow repo write access",
                plain_english_explanation="Active credential leak",
                fix_recommendation="Revoke and use GitHub Secrets",
            ),
        ]

    return VerdictReport(
        verdict=verdict,
        summary="Security audit completed.",
        target=".",
        blockers=blockers,
        warnings=[],
        suppressed_count=1,
        baselined_count=2,
    )


def test_build_pr_comment_markdown() -> None:
    """Verify markdown output contains marker, counts, top blockers, and masks secrets."""
    report = _create_sample_report(Verdict.DONT_SHIP)
    md = build_pr_comment_markdown(
        report, run_url="https://github.com/org/repo/actions/runs/123", commit_sha="abcdef123456"
    )

    # Hidden sticky marker
    assert PR_COMMENT_MARKER in md
    assert "## 🛡️ CRY Security Audit" in md
    assert "DO NOT SHIP" in md

    # Counts
    assert "| 🔴 **Blockers** | **2** | ❌ Blocked |" in md
    assert "| 🛡️ **Inline Suppressed** | **1** | Tracked |" in md
    assert "| 📦 **Baselined** | **2** | Ignored |" in md

    # Top blockers
    assert "SQL Injection Vulnerability (`CRY-SQLI-001`)" in md
    assert "src/database.py:34" in md
    assert "Exposed GitHub Token (`CRY-SECRET-001`)" in md

    # Secret masking: Never print secrets in full
    assert "ghp_ABCDEF****" in md
    assert "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456" not in md

    # Footer links
    assert "https://github.com/org/repo/actions/runs/123" in md
    assert "abcdef1" in md


def test_detect_pr_number_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify PR number detection from GITHUB_REF, GITHUB_EVENT_PATH, and direct env."""
    monkeypatch.setenv("GITHUB_REF", "refs/pull/77/merge")
    assert detect_pr_number() == 77

    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    monkeypatch.setenv("CRY_PR_NUMBER", "88")
    assert detect_pr_number() == 88


def test_post_new_pr_comment_mocked() -> None:
    """Verify posting a new comment when no existing comment has the sticky marker."""
    mock_get = MagicMock(status_code=200)
    mock_get.json.return_value = [{"id": 101, "body": "Regular user comment"}]

    mock_post = MagicMock(status_code=201)
    mock_post.json.return_value = {"id": 102}

    with patch("httpx.Client") as mock_client_cls:
        mock_client = MagicMock()
        mock_client.get.return_value = mock_get
        mock_client.post.return_value = mock_post
        mock_client_cls.return_value.__enter__.return_value = mock_client

        success = post_or_update_pr_comment(
            repo="owner/repo",
            pr_number=42,
            markdown_body=f"{PR_COMMENT_MARKER}\nTest Verdict",
            token="ghp_fake_token",
        )

        assert success is True
        mock_client.get.assert_called_once_with(
            "https://api.github.com/repos/owner/repo/issues/42/comments",
            headers={
                "Authorization": "Bearer ghp_fake_token",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": mock_client.get.call_args[1]["headers"]["User-Agent"],
            },
        )
        mock_client.post.assert_called_once()
        post_url = mock_client.post.call_args[0][0]
        assert post_url == "https://api.github.com/repos/owner/repo/issues/42/comments"


def test_update_existing_pr_comment_mocked() -> None:
    """Verify updating existing sticky comment (PATCH) when marker is found."""
    existing_comment = {
        "id": 9999,
        "body": f"{PR_COMMENT_MARKER}\nOld verdict content",
    }
    mock_get = MagicMock(status_code=200)
    mock_get.json.return_value = [existing_comment]

    mock_patch = MagicMock(status_code=200)
    mock_patch.json.return_value = {"id": 9999}

    with patch("httpx.Client") as mock_client_cls:
        mock_client = MagicMock()
        mock_client.get.return_value = mock_get
        mock_client.patch.return_value = mock_patch
        mock_client_cls.return_value.__enter__.return_value = mock_client

        success = post_or_update_pr_comment(
            repo="owner/repo",
            pr_number=42,
            markdown_body=f"{PR_COMMENT_MARKER}\nUpdated verdict",
            token="ghp_fake_token",
        )

        assert success is True
        mock_client.patch.assert_called_once()
        patch_url = mock_client.patch.call_args[0][0]
        assert patch_url == "https://api.github.com/repos/owner/repo/issues/comments/9999"


def test_read_only_token_fallback_to_step_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify fallback to $GITHUB_STEP_SUMMARY when GitHub API returns HTTP 403 on fork PR."""
    step_summary_file = tmp_path / "step_summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(step_summary_file))

    # Mock HTTP 403 Forbidden
    mock_get = MagicMock(status_code=403, text="Resource not accessible by integration")

    with patch("httpx.Client") as mock_client_cls:
        mock_client = MagicMock()
        mock_client.get.return_value = mock_get
        mock_client_cls.return_value.__enter__.return_value = mock_client

        success = post_or_update_pr_comment(
            repo="fork-user/repo",
            pr_number=10,
            markdown_body=f"{PR_COMMENT_MARKER}\nFallback Step Summary Content",
            token="ghp_fork_read_only",
        )

        # Fallback should succeed and write to step summary file
        assert success is True
        assert step_summary_file.exists()
        written = step_summary_file.read_text(encoding="utf-8")
        assert "Fallback Step Summary Content" in written


def test_cli_pr_comment_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test full 'cry pr-comment' CLI execution with report file and environment vars."""
    report = _create_sample_report(Verdict.SHIP)
    report_file = tmp_path / "report.json"
    report_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    monkeypatch.setenv("GITHUB_REF", "refs/pull/55/merge")
    monkeypatch.setenv("GITHUB_REPOSITORY", "aditya-27bytes/CRY")
    monkeypatch.setenv("GITHUB_TOKEN", "mock_token_123")

    mock_get = MagicMock(status_code=200)
    empty_comments: list[dict[str, object]] = []
    mock_get.json.return_value = empty_comments
    mock_post = MagicMock(status_code=201)

    with patch("httpx.Client") as mock_client_cls:
        mock_client = MagicMock()
        mock_client.get.return_value = mock_get
        mock_client.post.return_value = mock_post
        mock_client_cls.return_value.__enter__.return_value = mock_client

        result = runner.invoke(
            app,
            ["pr-comment", "--report", str(report_file)],
        )

        assert result.exit_code == 0
        assert "Successfully posted new sticky PR comment" in result.output
