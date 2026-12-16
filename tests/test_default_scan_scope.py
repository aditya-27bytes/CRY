"""Tests for the v0.5.3 default-scan-scope change: SCA + Config/Git audit now
run by default (not only under --full), Network/SSRF stays --full-only, and
--legacy-default restores the pre-0.5.3 Secrets+SAST-only behavior.
"""

from pathlib import Path

from typer.testing import CliRunner

from cry.cli import app


def _write_vulnerable_requirements(target_dir: Path) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "requirements.txt").write_text("requests==2.5.0\n", encoding="utf-8")


def test_default_scan_runs_sca_and_marks_finding_as_new(tmp_path: Path) -> None:
    """Default 'cry scan' must now run the SCA scanner and prefix the newly
    surfaced finding's title with the one-release migration marker."""
    target = tmp_path / "proj"
    _write_vulnerable_requirements(target)

    runner = CliRunner()
    result = runner.invoke(app, ["scan", str(target), "--no-ai", "--fail-on", "never"])

    assert result.exit_code == 0
    assert "Supply-Chain (SCA)" in result.output
    assert "[New in v0.5.3]" in result.output


def test_legacy_default_flag_skips_sca_entirely(tmp_path: Path) -> None:
    """--legacy-default must restore pre-0.5.3 behavior: Secrets+SAST only,
    so the vulnerable dependency is never surfaced and the verdict is SHIP."""
    target = tmp_path / "proj"
    _write_vulnerable_requirements(target)

    runner = CliRunner()
    result = runner.invoke(
        app, ["scan", str(target), "--no-ai", "--legacy-default", "--fail-on", "never"]
    )

    assert result.exit_code == 0
    assert "Secrets" in result.output and "SAST" in result.output and "only" in result.output
    assert "Supply-Chain (SCA)" not in result.output
    assert "[New in v0.5.3]" not in result.output
    assert "SAFE TO SHIP" in result.output


def test_full_scan_runs_sca_without_migration_marker(tmp_path: Path) -> None:
    """--full must still surface the SCA finding, but without the
    [New in v0.5.3] marker, since --full already ran SCA before this change."""
    target = tmp_path / "proj"
    _write_vulnerable_requirements(target)

    runner = CliRunner()
    result = runner.invoke(
        app, ["scan", str(target), "--full", "--no-ai", "--fail-on", "never"]
    )

    assert result.exit_code == 0
    assert "Supply-Chain (SCA)" in result.output
    assert "[New in v0.5.3]" not in result.output
    # Banner text can wrap across lines in the terminal panel, so check
    # collapsed-whitespace output rather than an exact substring.
    assert "Network" in result.output and "SSRF" in result.output
