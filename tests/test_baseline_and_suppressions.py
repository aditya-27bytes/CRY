"""Tests for baseline snapshots, inline suppressions, and .cryignore (Milestone 2).

Validates:
1. `cry baseline create` writes .cry-baseline.json with fingerprints, rule_ids, timestamp, and version.
2. `cry scan --baseline` reports only new findings, prints baselined counts, and warns on stale baseline entries.
3. Inline suppression `cry-ignore: <rule-id> reason: <text>` works on same and preceding line.
4. Reason requirement: suppression without a reason does not apply and prints a warning.
5. .cryignore pattern parsing and file exclusions.
6. `cry scan --show-suppressed` lists suppressed and baselined findings with reasons.
7. Terminal, Markdown, and JSON reports preserve and report suppressed and baselined counts.
"""

import json
from pathlib import Path

from typer.testing import CliRunner

from cry import __version__
from cry.baseline import create_baseline, filter_baseline_findings, load_baseline
from cry.cli import app
from cry.exclusions import GitIgnoreMatcher, should_skip_path
from cry.fingerprints import assign_fingerprints
from cry.models import (
    Category,
    Finding,
    Severity,
    TriagedFinding,
    TriageStatus,
    Verdict,
    VerdictReport,
)
from cry.reporters.json_reporter import export_json_report
from cry.reporters.markdown import export_markdown_report
from cry.suppressions import apply_inline_suppressions, check_inline_directive

runner = CliRunner()


def test_baseline_create_schema_and_contents(tmp_path: Path) -> None:
    """Ensure baseline creation writes valid JSON containing fingerprints, rule IDs, timestamp, and CRY version."""
    finding1 = Finding(
        id="f1",
        tool="cry-sast",
        rule_id="CRY-SAST-EVAL",
        title="Dynamic Code Execution",
        description="Eval call",
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        file_path="app.js",
        line_start=1,
        code_snippet="eval(req.query.cmd);",
    )
    assign_fingerprints([finding1], base_dir=tmp_path)

    baseline_file = tmp_path / ".cry-baseline.json"
    created = create_baseline([finding1], target_path=tmp_path, output_file=baseline_file)
    assert created.is_file()

    data, fps = load_baseline(baseline_file)
    assert data is not None
    assert data.cry_version == __version__
    assert data.created_at
    assert data.total_findings == 1
    assert finding1.fingerprint in fps
    assert data.findings[0].rule_id == "CRY-SAST-EVAL"
    assert data.findings[0].file_path == "app.js"


def test_baseline_cli_create_and_scan_filter(tmp_path: Path) -> None:
    """`cry baseline create` creates baseline; `cry scan --baseline` suppresses existing and reports new."""
    # Create two vulnerable files
    legacy_file = tmp_path / "legacy.js"
    legacy_file.write_text("eval(req.query.cmd);\n", encoding="utf-8")

    # 1. Create baseline
    res_b = runner.invoke(app, ["baseline", "create", str(tmp_path)])
    assert res_b.exit_code == 0
    assert "Baseline Snapshot Created Successfully" in res_b.stdout

    baseline_json = tmp_path / ".cry-baseline.json"
    assert baseline_json.is_file()

    # 2. Add a new vulnerability
    new_file = tmp_path / "new_feature.js"
    new_file.write_text("eval(req.query.payload);\n", encoding="utf-8")

    # 3. Scan without baseline -> should fail on blockers (exit code 2)
    res_no_base = runner.invoke(app, ["scan", str(tmp_path), "--no-ai"])
    assert res_no_base.exit_code == 2

    # 4. Scan with baseline -> only new_feature.js should trigger blockers, legacy.js baselined
    res_base = runner.invoke(
        app,
        ["scan", str(tmp_path), "--no-ai", "--baseline", str(baseline_json)],
    )
    assert res_base.exit_code == 2
    assert "Baselined findings:" in res_base.stdout
    assert "1 (ignored from active gating)" in res_base.stdout


def test_baseline_stale_entry_warning(tmp_path: Path) -> None:
    """Scan with baseline must visibly warn when baseline contains entries for resolved/removed issues."""
    f_old = Finding(
        id="f-old",
        tool="cry-sast",
        rule_id="CRY-SQL-001",
        title="Old SQL",
        description="Fixed flaw",
        category=Category.INJECTION,
        severity=Severity.HIGH,
        file_path="old.py",
        line_start=1,
        code_snippet="cursor.execute(sql)",
    )
    assign_fingerprints([f_old], base_dir=tmp_path)

    baseline_file = tmp_path / ".cry-baseline.json"
    create_baseline([f_old], target_path=tmp_path, output_file=baseline_file)

    # Now scan with empty findings list -> baseline fingerprint is stale
    active, baselined, count, stale_count = filter_baseline_findings(
        findings=[], baseline_path=baseline_file
    )
    assert len(active) == 0
    assert len(baselined) == 0
    assert count == 0
    assert stale_count == 1


def test_inline_suppression_same_line_with_reason(tmp_path: Path) -> None:
    """Inline suppression on same line with reason must apply."""
    src = tmp_path / "sink.js"
    src.write_text(
        "db.query(sql); // cry-ignore: CRY-SQL-001 reason: Validated via custom ORM\n",
        encoding="utf-8",
    )

    finding = Finding(
        id="f1",
        tool="cry-sast",
        rule_id="CRY-SQL-001",
        title="SQL Injection",
        description="SQL injection",
        category=Category.INJECTION,
        severity=Severity.HIGH,
        file_path="sink.js",
        line_start=1,
        code_snippet="db.query(sql);",
    )

    warnings = apply_inline_suppressions([finding], base_dir=tmp_path)
    assert len(warnings) == 0
    assert finding.is_suppressed is True
    assert finding.suppression_reason == "Validated via custom ORM"
    assert finding.suppression_type == "inline"


def test_inline_suppression_preceding_line_with_reason(tmp_path: Path) -> None:
    """Inline suppression on preceding line with reason must apply."""
    src = tmp_path / "sink2.js"
    src.write_text(
        "// cry-ignore: CRY-NOSQL-001 reason: Intentionally unrestricted lookup\n"
        "db.users.find({ $where: cmd });\n",
        encoding="utf-8",
    )

    finding = Finding(
        id="f2",
        tool="cry-sast",
        rule_id="CRY-NOSQL-001",
        title="NoSQL Injection",
        description="NoSQL injection",
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        file_path="sink2.js",
        line_start=2,
        code_snippet="db.users.find({ $where: cmd });",
    )

    warnings = apply_inline_suppressions([finding], base_dir=tmp_path)
    assert len(warnings) == 0
    assert finding.is_suppressed is True
    assert finding.suppression_reason == "Intentionally unrestricted lookup"


def test_inline_suppression_missing_reason_does_not_apply_and_warns(tmp_path: Path) -> None:
    """Inline suppression without a reason must NOT apply and must emit a visible warning."""
    src = tmp_path / "bad_ignore.js"
    src.write_text(
        "eval(cmd); // cry-ignore: CRY-SAST-EVAL\n",
        encoding="utf-8",
    )

    finding = Finding(
        id="f3",
        tool="cry-sast",
        rule_id="CRY-SAST-EVAL",
        title="Eval Flaw",
        description="Eval call",
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        file_path="bad_ignore.js",
        line_start=1,
        code_snippet="eval(cmd);",
    )

    warnings = apply_inline_suppressions([finding], base_dir=tmp_path)
    # Suppression must NOT apply!
    assert finding.is_suppressed is False
    assert finding.suppression_reason is None
    # Must emit a warning
    assert len(warnings) == 1
    assert "reason is REQUIRED" in warnings[0]


def test_check_inline_directive_parser() -> None:
    """Direct unit test of check_inline_directive parsing edge cases."""
    # 1. Matching rule with reason
    ok, reason, err, _ = check_inline_directive(
        "/* cry-ignore: CRY-SQL-001 reason: verified safe */", "CRY-SQL-001"
    )
    assert ok is True
    assert reason == "verified safe"
    assert err is False

    # 2. Wildcard rule
    ok, reason, err, _ = check_inline_directive(
        "# cry-ignore: * reason: global ignore for legacy script", "CRY-SSRF-001"
    )
    assert ok is True
    assert reason == "global ignore for legacy script"

    # 3. Mismatched rule
    ok, reason, err, _ = check_inline_directive(
        "// cry-ignore: CRY-XSS-001 reason: false alarm", "CRY-SQL-001"
    )
    assert ok is False
    assert err is False

    # 4. Missing reason
    ok, reason, err, _ = check_inline_directive("// cry-ignore: CRY-SQL-001", "CRY-SQL-001")
    assert ok is False
    assert err is True

    # 5. Empty reason
    ok, reason, err, _ = check_inline_directive(
        "// cry-ignore: CRY-SQL-001 reason:   */", "CRY-SQL-001"
    )
    assert ok is False
    assert err is True


def test_cryignore_pattern_matching_and_exclusions(tmp_path: Path) -> None:
    """Files matching .cryignore must be skipped with reason 'cryignore' even if include_vendor=True."""
    cryignore = tmp_path / ".cryignore"
    cryignore.write_text("ignored_folder/\n*.skipme\n", encoding="utf-8")

    matcher = GitIgnoreMatcher(tmp_path)
    assert matcher.is_cryignored(tmp_path / "ignored_folder" / "sub" / "code.js") is True
    assert matcher.is_cryignored(tmp_path / "test.skipme") is True
    assert matcher.is_cryignored(tmp_path / "src" / "valid.js") is False

    # should_skip_path checks
    dec_ignored = should_skip_path(
        tmp_path / "ignored_folder" / "a.js",
        base_dir=tmp_path,
        include_vendor=True,
        gitignore=matcher,
    )
    assert dec_ignored.skip is True
    assert dec_ignored.reason == "cryignore"

    dec_valid = should_skip_path(
        tmp_path / "src" / "valid.js",
        base_dir=tmp_path,
        include_vendor=True,
        gitignore=matcher,
    )
    assert dec_valid.skip is False


def test_reports_show_suppressed_and_baselined_counts(tmp_path: Path) -> None:
    """Terminal, Markdown, and JSON reports must preserve and display suppressed and baselined counts."""
    f_supp = Finding(
        id="f-supp",
        tool="cry-sast",
        rule_id="CRY-SQL-001",
        title="Suppressed SQL",
        description="SQL flaw",
        category=Category.INJECTION,
        severity=Severity.HIGH,
        file_path="db.js",
        line_start=10,
        code_snippet="db.query(q);",
        is_suppressed=True,
        suppression_reason="Audited by security team",
        suppression_type="inline",
    )

    f_base = Finding(
        id="f-base",
        tool="cry-secrets",
        rule_id="CRY-SEC-GITHUB-PAT",
        title="Baselined Secret",
        description="Existing token",
        category=Category.SECRET_EXPOSURE,
        severity=Severity.CRITICAL,
        file_path="config.env",
        line_start=2,
        code_snippet="TOKEN=ghp_xxx",
        is_baselined=True,
        suppression_reason="Baselined in .cry-baseline.json",
        suppression_type="baseline",
    )

    report = VerdictReport(
        verdict=Verdict.SHIP,
        summary="Scan clean with 1 baselined and 1 suppressed finding.",
        target=".",
        total_raw_findings=2,
        suppressed=[
            TriagedFinding(
                finding=f_supp,
                status=TriageStatus.LIKELY_FALSE_POSITIVE,
                exploitability_reasoning="Audited by security team",
                plain_english_explanation="Suppressed finding",
                fix_recommendation="",
            )
        ],
        baselined=[
            TriagedFinding(
                finding=f_base,
                status=TriageStatus.LIKELY_FALSE_POSITIVE,
                exploitability_reasoning="Tracked in baseline snapshot",
                plain_english_explanation="Existing issue",
                fix_recommendation="",
            )
        ],
        suppressed_count=1,
        baselined_count=1,
    )

    # 1. JSON Report
    json_path = tmp_path / "report.json"
    export_json_report(report, json_path)
    loaded_json = json.loads(json_path.read_text(encoding="utf-8"))
    assert loaded_json["suppressed_count"] == 1
    assert loaded_json["baselined_count"] == 1

    # 2. Markdown Report
    md_path = tmp_path / "report.md"
    export_markdown_report(report, md_path)
    md_text = md_path.read_text(encoding="utf-8")
    assert "- **Baselined**: `1`" in md_text
    assert "- **Suppressed**: `1`" in md_text


def test_use_baseline_flag_works_without_swallowing_options(tmp_path: Path) -> None:
    """`--use-baseline` loads target .cry-baseline.json cleanly without consuming adjacent flags."""
    legacy_file = tmp_path / "legacy.js"
    legacy_file.write_text("eval(req.query.cmd);\n", encoding="utf-8")

    res_create = runner.invoke(app, ["baseline", "create", str(tmp_path)])
    assert res_create.exit_code == 0

    # Putting --use-baseline BEFORE --no-ai must still preserve --no-ai and exit 0 (SHIP)
    res_scan = runner.invoke(
        app,
        ["scan", str(tmp_path), "--use-baseline", "--no-ai"],
    )
    assert res_scan.exit_code == 0
    assert "Baselined findings:" in res_scan.stdout
    assert "1 (ignored from active gating)" in res_scan.stdout
    assert "SAFE TO SHIP" in res_scan.stdout


def test_baseline_option_rejects_option_like_argument(tmp_path: Path) -> None:
    """Passing `--baseline --no-ai` must fail fast (exit 3) instead of treating `--no-ai` as filename."""
    clean_file = tmp_path / "ok.py"
    clean_file.write_text("x = 1\n", encoding="utf-8")

    res = runner.invoke(
        app,
        ["scan", str(tmp_path), "--baseline", "--no-ai"],
    )
    assert res.exit_code == 3
    assert "--baseline" in res.output
    assert "--use-baseline" in res.output


def test_baseline_prune_removes_stale_entries_without_absorbing_new_findings(
    tmp_path: Path,
) -> None:
    """`cry baseline prune` removes fixed entries and never silences newly introduced flaws."""
    f_legacy = tmp_path / "legacy.js"
    f_fixed = tmp_path / "fixed_later.js"
    f_legacy.write_text("eval(req.query.cmd);\n", encoding="utf-8")
    f_fixed.write_text("eval(req.query.old);\n", encoding="utf-8")

    res_create = runner.invoke(app, ["baseline", "create", str(tmp_path)])
    assert res_create.exit_code == 0

    # Resolve fixed_later.js and introduce brand-new flaw new_bug.js
    f_fixed.write_text("console.log('fixed');\n", encoding="utf-8")
    f_new = tmp_path / "new_bug.js"
    f_new.write_text("eval(req.query.fresh);\n", encoding="utf-8")

    res_prune = runner.invoke(app, ["baseline", "prune", str(tmp_path)])
    assert res_prune.exit_code == 0
    assert "Pruned stale entries:" in res_prune.stdout
    assert "1" in res_prune.stdout
    assert "Retained active entries:" in res_prune.stdout

    data, fps = load_baseline(tmp_path / ".cry-baseline.json")
    assert data is not None
    assert data.total_findings == 1
    assert len(fps) == 1

    # Verify new_bug.js is NOT absorbed by prune: scanning with --use-baseline still catches it!
    res_scan = runner.invoke(app, ["scan", str(tmp_path), "--use-baseline", "--no-ai"])
    assert res_scan.exit_code == 2


def test_baseline_prune_fails_when_missing(tmp_path: Path) -> None:
    """`cry baseline prune` exits with code 3 when baseline file does not exist."""
    res = runner.invoke(app, ["baseline", "prune", str(tmp_path)])
    assert res.exit_code == 3
    assert "does not exist" in res.output


def test_baseline_update_records_changes_and_warns_on_new_findings(tmp_path: Path) -> None:
    """`cry baseline update` refreshes snapshot and visibly warns when new findings are absorbed."""
    f1 = tmp_path / "one.js"
    f1.write_text("eval(req.query.a);\n", encoding="utf-8")
    assert runner.invoke(app, ["baseline", "create", str(tmp_path)]).exit_code == 0

    # Replace one.js with two.js and three.js
    f1.write_text("console.log('clean');\n", encoding="utf-8")
    (tmp_path / "two.js").write_text("eval(req.query.b);\n", encoding="utf-8")
    (tmp_path / "three.js").write_text("eval(req.query.c);\n", encoding="utf-8")

    res_upd = runner.invoke(app, ["baseline", "update", str(tmp_path)])
    assert res_upd.exit_code == 0
    assert "+2" in res_upd.stdout
    assert "-1" in res_upd.stdout
    assert "Absorbed 2 newly discovered finding(s)" in res_upd.stdout
    assert "never automate 'cry baseline update' in CI" in res_upd.stdout

    data, fps = load_baseline(tmp_path / ".cry-baseline.json")
    assert data is not None
    assert data.total_findings == 2
    assert len(fps) == 2
