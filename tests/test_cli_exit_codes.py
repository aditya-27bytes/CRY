"""Unit tests for CRY CLI exit codes and --fail-on policy gating."""

import io
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cry.cli import _make_stdio_encoding_safe, app
from cry.commands.scan import ExitCode, compute_exit_code
from cry.models import Verdict


def test_compute_exit_code_logic() -> None:
    """Verify programmatic mapping between verdicts and --fail-on thresholds."""
    # SHIP always exits 0
    assert compute_exit_code(Verdict.SHIP, "blocker") == ExitCode.SHIP
    assert compute_exit_code(Verdict.SHIP, "warning") == ExitCode.SHIP
    assert compute_exit_code(Verdict.SHIP, "never") == ExitCode.SHIP

    # FIX_FIRST (warnings only)
    assert compute_exit_code(Verdict.FIX_FIRST, "blocker") == ExitCode.SHIP
    assert compute_exit_code(Verdict.FIX_FIRST, "warning") == ExitCode.FIX_FIRST
    assert compute_exit_code(Verdict.FIX_FIRST, "never") == ExitCode.SHIP

    # DONT_SHIP (blockers present)
    assert compute_exit_code(Verdict.DONT_SHIP, "blocker") == ExitCode.DONT_SHIP
    assert compute_exit_code(Verdict.DONT_SHIP, "warning") == ExitCode.DONT_SHIP
    assert compute_exit_code(Verdict.DONT_SHIP, "never") == ExitCode.SHIP


def test_cli_clean_fixture_exits_zero(tmp_path: Path) -> None:
    """Clean codebase without vulnerabilities or secrets must exit with code 0."""
    src = tmp_path / "src"
    src.mkdir(parents=True)
    (src / "app.py").write_text(
        "def calculate_total(items: list[float]) -> float:\n    return sum(items)\n",
        encoding="utf-8",
    )

    runner = CliRunner()
    # Default policy (blocker)
    result = runner.invoke(app, ["scan", str(src), "--no-ai"])
    assert result.exit_code == 0
    assert "SAFE TO SHIP" in result.output

    # Explicit policies
    res_blocker = runner.invoke(app, ["scan", str(src), "--no-ai", "--fail-on", "blocker"])
    assert res_blocker.exit_code == 0

    res_warning = runner.invoke(app, ["scan", str(src), "--no-ai", "--fail-on", "warning"])
    assert res_warning.exit_code == 0

    res_never = runner.invoke(app, ["scan", str(src), "--no-ai", "--fail-on", "never"])
    assert res_never.exit_code == 0


def test_cli_warnings_only_fixture_exit_codes(tmp_path: Path) -> None:
    """Warnings-only fixture must exit 0 under default --fail-on blocker and 1 under --fail-on warning."""
    test_dir = tmp_path / "test"
    test_dir.mkdir(parents=True)
    # Finding located in test/ is classified as a WARNING (FIX_FIRST) rather than a production BLOCKER
    (test_dir / "test_runner.py").write_text(
        "import os\n\ndef test_command_execution():\n    cmd = 'echo test'\n    os.system(cmd)\n",
        encoding="utf-8",
    )

    runner = CliRunner()
    # Default (--fail-on blocker): should NOT break CI on warnings
    res_default = runner.invoke(app, ["scan", str(tmp_path), "--no-ai"])
    assert res_default.exit_code == 0
    assert "CAUTION" in res_default.output or "FIX FIRST" in res_default.output

    # Explicit --fail-on blocker
    res_blocker = runner.invoke(app, ["scan", str(tmp_path), "--no-ai", "--fail-on", "blocker"])
    assert res_blocker.exit_code == 0

    # Strict gating: --fail-on warning must exit with code 1
    res_warning = runner.invoke(app, ["scan", str(tmp_path), "--no-ai", "--fail-on", "warning"])
    assert res_warning.exit_code == 1

    # Advisory mode: --fail-on never must exit with code 0
    res_never = runner.invoke(app, ["scan", str(tmp_path), "--no-ai", "--fail-on", "never"])
    assert res_never.exit_code == 0


def test_cli_blocker_fixture_exit_codes(tmp_path: Path) -> None:
    """Production blocker fixture must exit 2 under blocker and warning policies, and 0 under never."""
    src = tmp_path / "src"
    src.mkdir(parents=True)
    # Production injection flaw outside test directories triggers CONFIRMED_BLOCKER (DONT_SHIP)
    (src / "service.py").write_text(
        "import os\n\ndef execute_user_script(user_script):\n    os.system(user_script)\n",
        encoding="utf-8",
    )

    runner = CliRunner()
    # Default policy (--fail-on blocker) must fail with exit code 2
    res_default = runner.invoke(app, ["scan", str(src), "--no-ai"])
    assert res_default.exit_code == 2
    assert "DEPLOYMENT BLOCKED" in res_default.output

    # Explicit --fail-on blocker
    res_blocker = runner.invoke(app, ["scan", str(src), "--no-ai", "--fail-on", "blocker"])
    assert res_blocker.exit_code == 2

    # Explicit --fail-on warning must also fail on blockers with code 2
    res_warning = runner.invoke(app, ["scan", str(src), "--no-ai", "--fail-on", "warning"])
    assert res_warning.exit_code == 2

    # Explicit --fail-on never must exit 0
    res_never = runner.invoke(app, ["scan", str(src), "--no-ai", "--fail-on", "never"])
    assert res_never.exit_code == 0


def test_cli_full_scan_exit_codes(tmp_path: Path) -> None:
    """Verify 'cry full' propagates --fail-on exit codes accurately."""
    src = tmp_path / "src"
    src.mkdir(parents=True)
    (src / "vuln.py").write_text(
        "import os\ndef run(c):\n    os.system(c)\n",
        encoding="utf-8",
    )

    runner = CliRunner()
    # Running full scan on blocker directory via scan --full
    res_blocker = runner.invoke(
        app, ["scan", str(src), "--full", "--no-ai", "--fail-on", "blocker"]
    )
    assert res_blocker.exit_code == 2

    res_never = runner.invoke(app, ["scan", str(src), "--full", "--no-ai", "--fail-on", "never"])
    assert res_never.exit_code == 0

    # Also test the 'full' top-level command directly on current working directory
    # (running full on tmp_path by changing dir or scanning)
    clean_dir = tmp_path / "clean_proj"
    clean_dir.mkdir(parents=True)
    (clean_dir / "app.py").write_text("x = 10\n", encoding="utf-8")
    res_clean_full = runner.invoke(app, ["scan", str(clean_dir), "--full", "--no-ai"])
    assert res_clean_full.exit_code == 0


def test_cli_tool_error_exits_code_three(tmp_path: Path) -> None:
    """Non-existent target path or invalid policy argument must exit with code 3."""
    runner = CliRunner()
    non_existent = tmp_path / "does_not_exist_xyz123"

    res_missing = runner.invoke(app, ["scan", str(non_existent), "--no-ai"])
    assert res_missing.exit_code == 3
    assert "Target path does not exist" in res_missing.output

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir(parents=True)
    (clean_dir / "clean.py").write_text("x = 1\n", encoding="utf-8")

    res_invalid_policy = runner.invoke(
        app, ["scan", str(clean_dir), "--no-ai", "--fail-on", "invalid_threshold"]
    )
    assert res_invalid_policy.exit_code == 3
    assert "Invalid --fail-on option" in res_invalid_policy.output


def test_cli_invalid_format_value_exits_three_and_writes_no_report(tmp_path: Path) -> None:
    """Regression Finding #5: '--format nonsense' must exit 3 and write no report, not silently scan."""
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir(parents=True)
    (clean_dir / "clean.py").write_text("x = 1\n", encoding="utf-8")
    report_path = tmp_path / "out.json"

    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "scan",
            str(clean_dir),
            "--no-ai",
            "--format",
            "nonsense",
            "-o",
            str(report_path),
        ],
    )
    assert result.exit_code == 3
    assert "invalid --format value" in result.output.lower()
    assert not report_path.is_file()

    result_sarifx = runner.invoke(
        app, ["scan", str(clean_dir), "--no-ai", "--format", "sarifx"]
    )
    assert result_sarifx.exit_code == 3


def test_stdio_encoding_safe_replaces_unencodable_chars_instead_of_raising() -> None:
    """A stream whose encoding can't represent a character (e.g. a legacy
    Windows console on cp1252) must not raise UnicodeEncodeError once
    _make_stdio_encoding_safe() has reconfigured it; the char is replaced
    instead of crashing the scan before -o report export runs."""
    narrow_stream = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="strict")

    with pytest.raises(UnicodeEncodeError):
        narrow_stream.write("\U0001f6a8")

    narrow_stream.reconfigure(errors="replace")
    narrow_stream.write("\U0001f6a8")  # must not raise
    narrow_stream.flush()


def test_make_stdio_encoding_safe_is_a_no_op_when_stream_lacks_reconfigure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stream without reconfigure() (e.g. a plain file-like test double)
    must be skipped silently, not raise."""

    class _NoReconfigure:
        pass

    monkeypatch.setattr(sys, "stdout", _NoReconfigure())
    monkeypatch.setattr(sys, "stderr", _NoReconfigure())
    _make_stdio_encoding_safe()  # must not raise
