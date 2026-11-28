"""Tests for deterministic finding fingerprints (Milestone 1).

Validates:
1. Fingerprints survive arbitrary line shifts when code content is unchanged.
2. Different findings (differing rule, path, code, or occurrence) produce distinct fingerprints.
3. Fingerprints are 100% identical across Windows ('\\', CRLF) and Linux ('/', LF) representations.
4. Duplicate identical lines in one file are deterministically disambiguated via ordinal occurrences.
5. Fingerprint is exposed in Finding model, TriagedFinding properties, and JSON export.
"""

import json
import tempfile
from pathlib import Path

from cry.fingerprints import (
    assign_fingerprints,
    normalize_code_snippet,
    normalize_relative_path,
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
from cry.reporters.json_reporter import export_json_report


def test_path_normalization() -> None:
    """Ensure path normalization converts Windows backslashes, collapses slashes, and removes leading '.'."""
    assert normalize_relative_path(r"src\routes\api.ts") == "src/routes/api.ts"
    assert normalize_relative_path("src/routes/api.ts") == "src/routes/api.ts"
    assert normalize_relative_path("./src/routes/api.ts") == "src/routes/api.ts"
    assert normalize_relative_path(r".\src\routes\api.ts") == "src/routes/api.ts"
    assert normalize_relative_path("src///routes//api.ts") == "src/routes/api.ts"
    assert (
        normalize_relative_path(r"C:\Users\Project\src\app.js", base_dir=r"C:\Users\Project")
        == "src/app.js"
    )
    assert (
        normalize_relative_path("/home/user/project/src/app.js", base_dir="/home/user/project")
        == "src/app.js"
    )


def test_code_snippet_normalization() -> None:
    """Ensure whitespace sequences, line breaks, tabs, and indentation are normalized cleanly."""
    c1 = "   const   val =   eval(req.query.cmd);  \n"
    c2 = "\tconst val = eval(req.query.cmd);\r\n"
    c3 = "const val = eval(req.query.cmd);"
    c4 = "const val =\n    eval(req.query.cmd);"

    assert normalize_code_snippet(c1) == "const val = eval(req.query.cmd);"
    assert normalize_code_snippet(c2) == "const val = eval(req.query.cmd);"
    assert normalize_code_snippet(c3) == "const val = eval(req.query.cmd);"
    assert normalize_code_snippet(c4) == "const val = eval(req.query.cmd);"


def test_fingerprint_survives_line_shifts() -> None:
    """Fingerprint must not change when a code snippet is moved up or down in a file."""
    f_line_10 = Finding(
        id="finding-10",
        tool="cry-sast",
        rule_id="CRY-SQL-001",
        title="SQL Injection",
        description="Raw string formatting in SQL query",
        category=Category.INJECTION,
        severity=Severity.HIGH,
        file_path="src/controllers/auth.py",
        line_start=10,
        line_end=10,
        code_snippet="cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')",
    )

    f_line_150 = Finding(
        id="finding-150",
        tool="cry-sast",
        rule_id="CRY-SQL-001",
        title="SQL Injection",
        description="Raw string formatting in SQL query",
        category=Category.INJECTION,
        severity=Severity.HIGH,
        file_path="src/controllers/auth.py",
        line_start=150,
        line_end=150,
        code_snippet="cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')",
    )

    assert f_line_10.fingerprint == f_line_150.fingerprint
    assert len(f_line_10.fingerprint) == 64


def test_different_findings_differ() -> None:
    """Varying rule_id, file_path, code_snippet, or occurrence must produce different fingerprints."""
    base = Finding(
        id="base",
        tool="cry-sast",
        rule_id="CRY-SQL-001",
        title="SQL Injection",
        description="SQL injection in query",
        category=Category.INJECTION,
        severity=Severity.HIGH,
        file_path="src/app.py",
        line_start=20,
        code_snippet="cursor.execute(query)",
    )

    diff_rule = Finding(
        id="diff-rule",
        tool="cry-sast",
        rule_id="CRY-SQL-002",
        title="Second SQL Rule",
        description="SQL injection",
        category=Category.INJECTION,
        severity=Severity.HIGH,
        file_path="src/app.py",
        line_start=20,
        code_snippet="cursor.execute(query)",
    )

    diff_path = Finding(
        id="diff-path",
        tool="cry-sast",
        rule_id="CRY-SQL-001",
        title="SQL Injection",
        description="SQL injection",
        category=Category.INJECTION,
        severity=Severity.HIGH,
        file_path="src/other.py",
        line_start=20,
        code_snippet="cursor.execute(query)",
    )

    diff_code = Finding(
        id="diff-code",
        tool="cry-sast",
        rule_id="CRY-SQL-001",
        title="SQL Injection",
        description="SQL injection",
        category=Category.INJECTION,
        severity=Severity.HIGH,
        file_path="src/app.py",
        line_start=20,
        code_snippet="cursor.execute(different_query)",
    )

    assert base.fingerprint != diff_rule.fingerprint
    assert base.fingerprint != diff_path.fingerprint
    assert base.fingerprint != diff_code.fingerprint


def test_fingerprint_identical_across_windows_and_linux_paths() -> None:
    """Ensure Windows backslashes and CRLF line endings produce the exact same fingerprint as Linux slashes and LF."""
    win_finding = Finding(
        id="win-1",
        tool="cry-sast",
        rule_id="CRY-NOSQL-001",
        title="MongoDB Injection",
        description="NoSQL injection risk",
        category=Category.INJECTION,
        severity=Severity.HIGH,
        file_path=r"backend\services\db.js",
        line_start=45,
        code_snippet="db.users.find({ $where: `this.name == '${req.query.name}'` });\r\n",
    )

    linux_finding = Finding(
        id="linux-1",
        tool="cry-sast",
        rule_id="CRY-NOSQL-001",
        title="MongoDB Injection",
        description="NoSQL injection risk",
        category=Category.INJECTION,
        severity=Severity.HIGH,
        file_path="backend/services/db.js",
        line_start=45,
        code_snippet="db.users.find({ $where: `this.name == '${req.query.name}'` });\n",
    )

    assert win_finding.fingerprint == linux_finding.fingerprint


def test_duplicate_identical_lines_in_one_file_disambiguated_deterministically() -> None:
    """Duplicate identical lines in a single file must get disambiguated deterministically and survive line shifts."""
    # Two identical calls to eval in the same file
    f1 = Finding(
        id="eval-1",
        tool="cry-sast",
        rule_id="CRY-SAST-EVAL",
        title="Dynamic Code Execution",
        description="Arbitrary code execution via eval",
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        file_path="src/eval_demo.js",
        line_start=12,
        code_snippet="eval(req.query.input);",
    )

    f2 = Finding(
        id="eval-2",
        tool="cry-sast",
        rule_id="CRY-SAST-EVAL",
        title="Dynamic Code Execution",
        description="Arbitrary code execution via eval",
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        file_path="src/eval_demo.js",
        line_start=48,
        code_snippet="eval(req.query.input);",
    )

    # Assign fingerprints to the batch
    assign_fingerprints([f1, f2])

    assert f1.occurrence == 0
    assert f2.occurrence == 1
    assert f1.fingerprint != f2.fingerprint

    # Verify order independence: even if input list is reversed, sorting by line assigns 0 to earlier line
    assign_fingerprints([f2, f1])
    assert f1.occurrence == 0
    assert f2.occurrence == 1

    # Now simulate adding 20 lines at the top of the file:
    # line 12 -> line 32, line 48 -> line 68
    f1_shifted = Finding(
        id="eval-1-shift",
        tool="cry-sast",
        rule_id="CRY-SAST-EVAL",
        title="Dynamic Code Execution",
        description="Arbitrary code execution via eval",
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        file_path="src/eval_demo.js",
        line_start=32,
        code_snippet="eval(req.query.input);",
    )

    f2_shifted = Finding(
        id="eval-2-shift",
        tool="cry-sast",
        rule_id="CRY-SAST-EVAL",
        title="Dynamic Code Execution",
        description="Arbitrary code execution via eval",
        category=Category.INJECTION,
        severity=Severity.CRITICAL,
        file_path="src/eval_demo.js",
        line_start=68,
        code_snippet="eval(req.query.input);",
    )

    assign_fingerprints([f1_shifted, f2_shifted])
    assert f1_shifted.occurrence == 0
    assert f2_shifted.occurrence == 1

    # Key assertion: shifted fingerprints match original fingerprints exactly!
    assert f1_shifted.fingerprint == f1.fingerprint
    assert f2_shifted.fingerprint == f2.fingerprint


def test_fingerprint_exposed_in_model_and_json_export() -> None:
    """Fingerprint must be present on Finding, accessible via TriagedFinding, and present in JSON report."""
    finding = Finding(
        id="test-exp",
        tool="cry-secrets",
        rule_id="CRY-SEC-GITHUB-PAT",
        title="GitHub Personal Access Token",
        description="Leaked GitHub token",
        category=Category.SECRET_EXPOSURE,
        severity=Severity.CRITICAL,
        file_path="config/tokens.env",
        line_start=4,
        code_snippet="GH_TOKEN = 'ghp_1234567890abcdef1234567890abcdef1234'",
    )

    # 1. Model fields
    assert finding.fingerprint
    assert len(finding.fingerprint) == 64
    assert finding.rule_id == "CRY-SEC-GITHUB-PAT"

    # 2. TriagedFinding property
    triaged = TriagedFinding(
        finding=finding,
        status=TriageStatus.CONFIRMED_BLOCKER,
        exploitability_reasoning="Live credential found in environment configuration.",
        plain_english_explanation="A live GitHub personal access token was discovered.",
        fix_recommendation="Rotate and revoke this token immediately.",
    )
    assert triaged.fingerprint == finding.fingerprint
    assert triaged.rule_id == "CRY-SEC-GITHUB-PAT"

    # 3. JSON export
    report = VerdictReport(
        verdict=Verdict.DONT_SHIP,
        summary="Critical credential leak found.",
        target="./repo",
        total_raw_findings=1,
        blockers=[triaged],
    )

    dumped = report.model_dump()
    assert "fingerprint" in dumped["blockers"][0]["finding"]
    assert dumped["blockers"][0]["finding"]["fingerprint"] == finding.fingerprint

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        tmp_path = Path(tmp.name)

    try:
        saved_file = export_json_report(report, tmp_path)
        content = json.loads(saved_file.read_text(encoding="utf-8"))
        blocker = content["blockers"][0]["finding"]
        assert blocker["fingerprint"] == finding.fingerprint
        assert blocker["rule_id"] == "CRY-SEC-GITHUB-PAT"
        assert blocker["occurrence"] == 0
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


def test_existing_single_line_sast_fingerprints_remain_stable() -> None:
    """Adding Python logical-line scanning must keep existing single-line SAST fingerprints unchanged."""
    from cry.fingerprints import compute_finding_fingerprint
    from cry.scanners.sast import scan_file

    fixtures_dir = Path(__file__).parent / "fixtures"
    target = fixtures_dir / "vulnerable_app.py"

    findings = scan_file(target, fixtures_dir, include_tests_and_docs=True)
    assign_fingerprints(findings, base_dir=fixtures_dir)

    by_rule_line = {(f.rule_id, f.line_start): f for f in findings}
    expected_single_lines = [
        ("CRY-SQLI-002", 36, 'query = f"SELECT * FROM users WHERE id = {user_id}"'),
        ("CRY-CMDI-001", 42, 'os.system("ping " + user_input)'),
        ("CRY-CMDI-001", 46, "subprocess.run(cmd, shell=True)"),
        ("CRY-EVAL-001", 51, "result = eval(data)"),
        ("CRY-DESER-001", 57, "return pickle.loads(raw_bytes)"),
        ("CRY-DEBUG-001", 61, "app.debug = True"),
        ("CRY-SSL-001", 68, "response = requests.get(url, verify=False)"),
        ("CRY-CSRF-001", 71, "WTF_CSRF_ENABLED = False"),
    ]

    for rule_id, exp_line, exp_snippet in expected_single_lines:
        finding = by_rule_line[(rule_id, exp_line)]
        assert finding.line_start == exp_line
        assert finding.line_end == exp_line
        assert finding.code_snippet == exp_snippet
        expected_fp = compute_finding_fingerprint(
            rule_id=rule_id,
            file_path="vulnerable_app.py",
            code_snippet=exp_snippet,
            occurrence=finding.occurrence,
        )
        assert finding.fingerprint == expected_fp
