"""Tests for cry fix command: pre-verification, unified diffs, rollback, dry-run, and boundary checks."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from cry.cli import app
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


def _create_report_with_finding(
    file_path: str,
    line_start: int,
    line_end: int,
    original_snippet: str,
    suggested_fix: str,
) -> VerdictReport:
    """Helper to create a VerdictReport with a fixable finding."""
    f = Finding(
        id="f1",
        tool="sast",
        category=Category.INJECTION,
        severity=Severity.HIGH,
        title="Insecure YAML Load",
        description="yaml.load() without Loader allows arbitrary code execution",
        file_path=file_path,
        line_start=line_start,
        line_end=line_end,
        code_snippet=original_snippet,
        rule_id="CRY-YAML-001",
        suggested_fix=suggested_fix,
    )
    return VerdictReport(
        verdict=Verdict.DONT_SHIP,
        summary="Found 1 fixable flaw",
        target=".",
        blockers=[
            TriagedFinding(
                finding=f,
                status=TriageStatus.CONFIRMED_BLOCKER,
                exploitability_reasoning="Arbitrary code execution via YAML deserialization",
                plain_english_explanation="Use safe_load instead of load",
                fix_recommendation="Replace with yaml.safe_load",
                suggested_replacement_code=suggested_fix,
            )
        ],
        warnings=[],
    )


def test_apply_fix_successfully(tmp_path: Path) -> None:
    """Verify that cry fix applies the replacement and updates the file on disk."""
    sample_file = tmp_path / "app.py"
    sample_file.write_text("import yaml\ndata = yaml.load(raw)\nprint(data)\n", encoding="utf-8")

    report = _create_report_with_finding(
        file_path="app.py",
        line_start=2,
        line_end=2,
        original_snippet="data = yaml.load(raw)",
        suggested_fix="data = yaml.safe_load(raw)",
    )
    report_file = tmp_path / "report.json"
    report_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    result = runner.invoke(
        app,
        ["fix", str(tmp_path), "--report", str(report_file), "--yes"],
    )

    assert result.exit_code == 0
    assert "Successfully applied fix" in result.output

    updated_content = sample_file.read_text(encoding="utf-8")
    assert "data = yaml.safe_load(raw)" in updated_content
    assert "data = yaml.load(raw)" not in updated_content


def test_refuse_when_target_lines_changed(tmp_path: Path) -> None:
    """Verify that cry fix refuses to apply if target code lines changed since the scan."""
    sample_file = tmp_path / "app.py"
    # File content differs from what the scanner recorded
    sample_file.write_text("import yaml\ndata = custom_parse(raw)\nprint(data)\n", encoding="utf-8")

    report = _create_report_with_finding(
        file_path="app.py",
        line_start=2,
        line_end=2,
        original_snippet="data = yaml.load(raw)",  # Does NOT match 'custom_parse'
        suggested_fix="data = yaml.safe_load(raw)",
    )
    report_file = tmp_path / "report.json"
    report_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    result = runner.invoke(
        app,
        ["fix", str(tmp_path), "--report", str(report_file), "--yes"],
    )

    assert result.exit_code == 0
    assert "Refused to apply fix" in result.output
    assert "has changed since the scan" in result.output

    # File must not be modified
    assert (
        sample_file.read_text(encoding="utf-8")
        == "import yaml\ndata = custom_parse(raw)\nprint(data)\n"
    )


def test_rollback_on_syntax_error(tmp_path: Path) -> None:
    """Verify that cry fix rolls back changes if the replacement causes a syntax error."""
    sample_file = tmp_path / "script.py"
    original_code = "import os\ncmd = 'echo 1'\n"
    sample_file.write_text(original_code, encoding="utf-8")

    # Suggested fix contains invalid Python syntax
    invalid_fix = "cmd = def invalid_syntax(:::"
    report = _create_report_with_finding(
        file_path="script.py",
        line_start=2,
        line_end=2,
        original_snippet="cmd = 'echo 1'",
        suggested_fix=invalid_fix,
    )
    report_file = tmp_path / "report.json"
    report_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    result = runner.invoke(
        app,
        ["fix", str(tmp_path), "--report", str(report_file), "--yes"],
    )

    assert result.exit_code == 0
    assert "Rollback" in result.output
    assert "Reverted changes" in result.output

    # File was rolled back to original content
    assert sample_file.read_text(encoding="utf-8") == original_code


def test_dry_run_flag(tmp_path: Path) -> None:
    """Verify that --dry-run prints unified diff but makes zero changes to files on disk."""
    sample_file = tmp_path / "app.py"
    original_code = "import yaml\ndata = yaml.load(raw)\n"
    sample_file.write_text(original_code, encoding="utf-8")

    report = _create_report_with_finding(
        file_path="app.py",
        line_start=2,
        line_end=2,
        original_snippet="data = yaml.load(raw)",
        suggested_fix="data = yaml.safe_load(raw)",
    )
    report_file = tmp_path / "report.json"
    report_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    result = runner.invoke(
        app,
        ["fix", str(tmp_path), "--report", str(report_file), "--dry-run"],
    )

    assert result.exit_code == 0
    assert "Unified Diff" in result.output
    assert "Dry run" in result.output

    # File was NOT modified
    assert sample_file.read_text(encoding="utf-8") == original_code


def test_boundary_check_refusal(tmp_path: Path) -> None:
    """Verify that cry fix strictly refuses to touch any file outside the project root."""
    inside_dir = tmp_path / "project"
    inside_dir.mkdir()

    outside_file = tmp_path / "outside.py"
    outside_file.write_text("secret = '123'\n", encoding="utf-8")

    # Report specifies relative path pointing outside project root
    report = _create_report_with_finding(
        file_path="../outside.py",
        line_start=1,
        line_end=1,
        original_snippet="secret = '123'",
        suggested_fix="secret = os.environ['SECRET']",
    )
    report_file = inside_dir / "report.json"
    report_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    result = runner.invoke(
        app,
        ["fix", str(inside_dir), "--report", str(report_file), "--yes"],
    )

    assert result.exit_code == 0
    assert "Refused" in result.output
    assert "outside project root" in result.output

    # Outside file untouched
    assert outside_file.read_text(encoding="utf-8") == "secret = '123'\n"


def test_fix_skips_test_files_by_default(tmp_path: Path) -> None:
    """Verify that cry fix skips test and fixture files by default unless --include-tests is passed."""
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    test_file = tests_dir / "test_eval.py"
    original_code = "def test_eval():\n    code = 'eval(cmd)'\n"
    test_file.write_text(original_code, encoding="utf-8")

    report = _create_report_with_finding(
        file_path="tests/test_eval.py",
        line_start=2,
        line_end=2,
        original_snippet="code = 'eval(cmd)'",
        suggested_fix="code = 'json.loads(cmd)'",
    )
    report_file = tmp_path / "report.json"
    report_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    # Run cry fix without --include-tests -> test file must be skipped
    result = runner.invoke(
        app,
        ["fix", str(tmp_path), "--report", str(report_file), "--yes"],
    )
    assert result.exit_code == 0
    assert "No findings with automated fixes available" in result.output
    assert test_file.read_text(encoding="utf-8") == original_code

    # Run cry fix WITH --include-tests -> applies fix
    res_inc = runner.invoke(
        app,
        ["fix", str(tmp_path), "--report", str(report_file), "--yes", "--include-tests"],
    )
    assert res_inc.exit_code == 0
    assert (
        test_file.read_text(encoding="utf-8") == "def test_eval():\n    code = 'json.loads(cmd)'\n"
    )
