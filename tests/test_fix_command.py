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


def test_reproduction_os_system_example_only_not_applied_even_with_yes(tmp_path: Path) -> None:
    """Exact reproduction from review #1: 'os.system(\"ls \" + name)' must NOT become ping/host with --yes."""
    app_file = tmp_path / "route.py"
    original_code = (
        "import os\n\n"
        "def run_cmd(request):\n"
        "    name = request.args.get('n')\n"
        "    os.system('ls ' + name)\n"
    )
    app_file.write_text(original_code, encoding="utf-8")

    result = runner.invoke(app, ["fix", str(tmp_path), "--yes"])

    assert result.exit_code == 0
    assert "Example (not applicable as-is)" in result.output
    content_after = app_file.read_text(encoding="utf-8")
    assert content_after == original_code
    assert "host" not in content_after
    assert "ping" not in content_after


def test_verified_context_fix_applies_and_rescans_clean(tmp_path: Path) -> None:
    """A deterministic verified fix applies safely and re-scans clean with 0 findings."""
    app_file = tmp_path / "loader.py"
    app_file.write_text(
        "import yaml\n\n"
        "def parse_cfg(raw: str):\n"
        "    cfg = yaml.load(raw, Loader=yaml.Loader)\n"
        "    return cfg\n",
        encoding="utf-8",
    )

    result = runner.invoke(app, ["fix", str(tmp_path), "--yes"])

    assert result.exit_code == 0
    assert "Successfully applied fix" in result.output
    assert "Re-scan:" in result.output
    assert "resolved; 0 new findings introduced" in result.output

    updated = app_file.read_text(encoding="utf-8")
    assert "cfg = yaml.safe_load(raw)" in updated
    assert "yaml.load(" not in updated


def test_ai_triage_undefined_name_rolls_back(tmp_path: Path) -> None:
    """AI suggested_replacement_code introducing an undefined variable must roll back cleanly."""
    app_file = tmp_path / "handler.py"
    original_code = "import os\n\ndef handle(name: str):\n    os.system('ls ' + name)\n"
    app_file.write_text(original_code, encoding="utf-8")

    f = Finding(
        id="ai-1",
        tool="cry-sast",
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        title="Command Injection",
        description="Command injection",
        file_path="handler.py",
        line_start=4,
        line_end=4,
        code_snippet="os.system('ls ' + name)",
        rule_id="CRY-CMDI-001",
    )
    report = VerdictReport(
        verdict=Verdict.DONT_SHIP,
        summary="Blocker",
        target=str(tmp_path),
        blockers=[
            TriagedFinding(
                finding=f,
                status=TriageStatus.CONFIRMED_BLOCKER,
                exploitability_reasoning="Command injection",
                plain_english_explanation="Unsafe shell call",
                fix_recommendation="Use subprocess list",
                suggested_replacement_code='subprocess.run(["ping", "-c", "1", host], check=True)',
                replacement_kind="ai",
            )
        ],
    )
    report_file = tmp_path / "report.json"
    report_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    result = runner.invoke(
        app,
        ["fix", str(tmp_path), "--report", str(report_file), "--yes"],
    )

    assert result.exit_code == 0
    assert "Rollback" in result.output
    assert "host" in result.output
    assert app_file.read_text(encoding="utf-8") == original_code


def test_ai_triage_missing_non_stdlib_import_refused(tmp_path: Path) -> None:
    """AI patch requiring an unimported non-stdlib package is refused cleanly."""
    app_file = tmp_path / "service.py"
    original_code = "def verify(tok: str):\n    return tok\n"
    app_file.write_text(original_code, encoding="utf-8")

    f = Finding(
        id="ai-imp-1",
        tool="cry-sast",
        category=Category.AUTHENTICATION,
        severity=Severity.CRITICAL,
        title="Unverified Token",
        description="Needs validation",
        file_path="service.py",
        line_start=2,
        line_end=2,
        code_snippet="return tok",
        rule_id="CRY-CUSTOM-001",
    )
    report = VerdictReport(
        verdict=Verdict.DONT_SHIP,
        summary="Blocker",
        target=str(tmp_path),
        blockers=[
            TriagedFinding(
                finding=f,
                status=TriageStatus.CONFIRMED_BLOCKER,
                exploitability_reasoning="Missing check",
                plain_english_explanation="Missing validation",
                fix_recommendation="Use pyjwt",
                suggested_replacement_code="return jwt.decode(tok, 'sec', algorithms=['HS256'])",
                replacement_kind="ai",
            )
        ],
    )
    report_file = tmp_path / "report.json"
    report_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    result = runner.invoke(
        app,
        ["fix", str(tmp_path), "--report", str(report_file), "--yes"],
    )

    assert result.exit_code == 0
    assert "Refused" in result.output
    assert "jwt" in result.output
    assert app_file.read_text(encoding="utf-8") == original_code


def test_ai_triage_valid_stdlib_patch_adds_import_and_passes_rescan(tmp_path: Path) -> None:
    """AI patch replacing os.system with valid subprocess.run list adds stdlib import and passes."""
    app_file = tmp_path / "runner_ok.py"
    app_file.write_text(
        "import os\n\ndef list_dir(target: str) -> None:\n    os.system('ls ' + target)\n",
        encoding="utf-8",
    )

    f = Finding(
        id="ai-ok-1",
        tool="cry-sast",
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        title="Command Injection",
        description="Command injection",
        file_path="runner_ok.py",
        line_start=4,
        line_end=4,
        code_snippet="os.system('ls ' + target)",
        rule_id="CRY-CMDI-001",
    )
    report = VerdictReport(
        verdict=Verdict.DONT_SHIP,
        summary="Blocker",
        target=str(tmp_path),
        blockers=[
            TriagedFinding(
                finding=f,
                status=TriageStatus.CONFIRMED_BLOCKER,
                exploitability_reasoning="Command injection",
                plain_english_explanation="Unsafe shell call",
                fix_recommendation="Use subprocess.run without shell=True",
                suggested_replacement_code="subprocess.run(['ls', target], check=True)",
                replacement_kind="ai",
            )
        ],
    )
    report_file = tmp_path / "report.json"
    report_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    result = runner.invoke(
        app,
        ["fix", str(tmp_path), "--report", str(report_file), "--yes"],
    )

    assert result.exit_code == 0
    assert "Added required stdlib import(s): subprocess" in result.output
    assert "Successfully applied fix" in result.output
    updated = app_file.read_text(encoding="utf-8")
    assert "import subprocess" in updated
    assert "subprocess.run(['ls', target], check=True)" in updated


def test_rollback_if_patch_introduces_new_finding_on_rescan(tmp_path: Path) -> None:
    """If replacement clears original rule but introduces a new flaw on re-scan, cry fix must roll back."""
    app_file = tmp_path / "swap.py"
    original_code = (
        "import yaml\n\ndef load_it(raw: str):\n    return yaml.load(raw, Loader=yaml.Loader)\n"
    )
    app_file.write_text(original_code, encoding="utf-8")

    f = Finding(
        id="ai-new-vuln",
        tool="cry-sast",
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        title="Unsafe Deserialization",
        description="yaml.load used",
        file_path="swap.py",
        line_start=4,
        line_end=4,
        code_snippet="return yaml.load(raw, Loader=yaml.Loader)",
        rule_id="CRY-DESER-001",
    )
    report = VerdictReport(
        verdict=Verdict.DONT_SHIP,
        summary="Blocker",
        target=str(tmp_path),
        blockers=[
            TriagedFinding(
                finding=f,
                status=TriageStatus.CONFIRMED_BLOCKER,
                exploitability_reasoning="Unsafe YAML",
                plain_english_explanation="Unsafe deserialization",
                fix_recommendation="Bad replacement",
                suggested_replacement_code="return eval(raw)",
                replacement_kind="ai",
            )
        ],
    )
    report_file = tmp_path / "report.json"
    report_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    result = runner.invoke(
        app,
        ["fix", str(tmp_path), "--report", str(report_file), "--yes"],
    )

    assert result.exit_code == 0
    assert "Rollback" in result.output
    assert "introduced new finding(s)" in result.output
    assert app_file.read_text(encoding="utf-8") == original_code


def test_yes_cannot_apply_example_only_report_entries(tmp_path: Path) -> None:
    """Explicit example-only TriagedFinding in report.json must NEVER be applied even with --yes."""
    app_file = tmp_path / "app.py"
    original_code = "SECRET = 'abc1234567890abcdef'\n"
    app_file.write_text(original_code, encoding="utf-8")

    f = Finding(
        id="ex-1",
        tool="cry-secrets",
        category=Category.SECRET_EXPOSURE,
        severity=Severity.CRITICAL,
        title="Exposed Secret",
        description="Secret leak",
        file_path="app.py",
        line_start=1,
        line_end=1,
        code_snippet="SECRET = 'abc1234567890abcdef'",
        rule_id="CRY-SEC-GENERIC-PASSWORD",
        suggested_fix='API_KEY = os.environ["API_KEY"]',
        fix_kind="example",
    )
    report = VerdictReport(
        verdict=Verdict.DONT_SHIP,
        summary="Secret leak",
        target=str(tmp_path),
        blockers=[
            TriagedFinding(
                finding=f,
                status=TriageStatus.CONFIRMED_BLOCKER,
                exploitability_reasoning="Secret exposed",
                plain_english_explanation="Hardcoded secret",
                fix_recommendation="Move to env",
                suggested_replacement_code='API_KEY = os.environ["API_KEY"]',
                replacement_kind="example",
            )
        ],
    )
    report_file = tmp_path / "report.json"
    report_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    result = runner.invoke(
        app,
        ["fix", str(tmp_path), "--report", str(report_file), "--yes"],
    )

    assert result.exit_code == 0
    assert "Example (not applicable as-is)" in result.output
    assert app_file.read_text(encoding="utf-8") == original_code


def test_js_verified_fix_uses_node_check_and_rolls_back_bad_js(tmp_path: Path) -> None:
    """Verified JS fix passes; invalid JS triggers node --check rollback or skips gracefully when node missing."""
    import shutil

    js_ok = tmp_path / "client.js"
    js_ok.write_text("const opts = { rejectUnauthorized: false };\n", encoding="utf-8")
    res_ok = runner.invoke(app, ["fix", str(js_ok), "--yes"])
    assert res_ok.exit_code == 0
    assert "Successfully applied fix" in res_ok.output
    assert js_ok.read_text(encoding="utf-8") == "const opts = { rejectUnauthorized: true };\n"

    if shutil.which("node"):
        js_bad = tmp_path / "broken.js"
        orig_js = "const opts = { rejectUnauthorized: false };\n"
        js_bad.write_text(orig_js, encoding="utf-8")
        f = Finding(
            id="js-1",
            tool="cry-sast",
            category=Category.MISCONFIGURATION,
            severity=Severity.HIGH,
            title="SSL Verification Disabled",
            description="TLS disabled",
            file_path="broken.js",
            line_start=1,
            line_end=1,
            code_snippet="const opts = { rejectUnauthorized: false };",
            rule_id="CRY-SSL-001",
        )
        report = VerdictReport(
            verdict=Verdict.DONT_SHIP,
            summary="SSL",
            target=str(tmp_path),
            blockers=[
                TriagedFinding(
                    finding=f,
                    status=TriageStatus.CONFIRMED_BLOCKER,
                    exploitability_reasoning="MitM",
                    plain_english_explanation="Disabled TLS",
                    fix_recommendation="Enable TLS",
                    suggested_replacement_code="const opts = {{{{{;",
                    replacement_kind="ai",
                )
            ],
        )
        rep_path = tmp_path / "js_rep.json"
        rep_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        res_bad = runner.invoke(app, ["fix", str(tmp_path), "--report", str(rep_path), "--yes"])
        assert res_bad.exit_code == 0
        assert "Rollback" in res_bad.output
        assert js_bad.read_text(encoding="utf-8") == orig_js


def test_js_warns_when_node_binary_missing(tmp_path: Path, monkeypatch: object) -> None:
    """When 'node' is missing from PATH, JS validation emits a clear warning instead of failing."""
    from pytest import MonkeyPatch

    assert isinstance(monkeypatch, MonkeyPatch)
    monkeypatch.setattr("cry.remediation.shutil.which", lambda _cmd: None)

    js_file = tmp_path / "client.js"
    js_file.write_text("const opts = { rejectUnauthorized: false };\n", encoding="utf-8")
    res = runner.invoke(app, ["fix", str(js_file), "--yes"])
    assert res.exit_code == 0
    assert "JavaScript syntax validation was skipped" in res.output
    assert "Successfully applied fix" in res.output


def test_cry_fix_yaml_positional_and_multiline_shapes(tmp_path: Path) -> None:
    """Deterministic yaml.load positional FullLoader and multi-line calls fix cleanly and re-scan clean."""
    app_file = tmp_path / "yaml_shapes.py"
    app_file.write_text(
        "import yaml\n\n"
        "def load_positional(f):\n"
        "    return yaml.load(f, yaml.FullLoader)\n\n"
        "def load_multiline_pos(f):\n"
        "    data = yaml.load(\n"
        "        f,\n"
        "        yaml.FullLoader,\n"
        "    )\n"
        "    return data\n\n"
        "def load_multiline_missing(f):\n"
        "    return yaml.load(\n"
        "        f,\n"
        "    )\n",
        encoding="utf-8",
    )

    res = runner.invoke(app, ["fix", str(tmp_path), "--yes"])
    assert res.exit_code == 0
    assert "Successfully applied fix" in res.output

    updated = app_file.read_text(encoding="utf-8")
    assert "yaml.load" not in updated
    assert "    return yaml.safe_load(f)\n" in updated
    assert "    data = yaml.safe_load(f)\n" in updated

    # Re-scanning the patched file must produce zero findings
    from cry.scanners.sast import scan_file as sast_scan

    assert sast_scan(app_file, tmp_path, include_tests_and_docs=True) == []


def test_cry_fix_refuses_unknown_extra_nested_or_bare_yaml_calls(tmp_path: Path) -> None:
    """Ambiguous yaml.load calls (extra args, nested calls, unknown loader, bare load) are detected but never rewritten."""
    app_file = tmp_path / "ambiguous_yaml.py"
    original_code = (
        "import yaml\n"
        "from yaml import load, FullLoader\n\n"
        "def parse_all(f, custom_loader, process):\n"
        "    a = yaml.load(f, custom_loader)\n"
        "    b = yaml.load(f, yaml.FullLoader, extra=True)\n"
        '    c = yaml.load(open("cfg.yml"), yaml.FullLoader)\n'
        "    d = process(yaml.load(f, yaml.FullLoader))\n"
        "    e = load(f, FullLoader)\n"
        "    return a, b, c, d, e\n"
    )
    app_file.write_text(original_code, encoding="utf-8")

    from cry.scanners.sast import scan_file as sast_scan

    findings = sast_scan(app_file, tmp_path, include_tests_and_docs=True)
    deser_lines = {f.line_start for f in findings if f.cwe_id == "CWE-502"}
    assert {5, 6, 7, 8, 9}.issubset(deser_lines), f"Expected all 5 detected, got {deser_lines}"

    res = runner.invoke(app, ["fix", str(tmp_path), "--yes"])
    assert res.exit_code == 0
    assert "Example (not applicable as-is)" in res.output
    assert "Successfully applied fix" not in res.output
    assert app_file.read_text(encoding="utf-8") == original_code


def test_list_supported_rules_all_produce_verified_fixes() -> None:
    """Every rule/shape reported by `cry fix --list-supported` must derive a real fix cleanly."""
    import ast
    import re

    from cry.remediation import derive_verified_fix, get_supported_verified_fix_specs

    res = runner.invoke(app, ["fix", "--list-supported"])
    assert res.exit_code == 0
    output = res.output

    specs = get_supported_verified_fix_specs()
    assert specs

    # Verify CLI output matches the authoritative registry and omits example-only rules
    listed_rule_ids = re.findall(r"^- ([A-Za-z0-9_-]+) \[", output, flags=re.MULTILINE)
    assert listed_rule_ids == [spec.rule_id for spec in specs]
    assert "CRY-CMDI-001" not in listed_rule_ids
    assert "CRY-SQLI-001" not in listed_rule_ids
    assert "never written to disk" in output

    for spec in specs:
        assert spec.rule_id in output
        for shape in spec.shapes:
            assert shape.shape in output
            for ext in spec.extensions:
                derived = derive_verified_fix(spec.rule_id, shape.sample_code, ext)
                assert derived is not None, (
                    f"{spec.rule_id} ({ext}) listed shape {shape.shape!r} "
                    f"returned None for sample {shape.sample_code!r}"
                )
                assert derived != shape.sample_code
                if ext == ".py":
                    ast.parse(derived)
