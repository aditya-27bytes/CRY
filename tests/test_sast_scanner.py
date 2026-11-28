"""Tests for the SAST code pattern scanner."""

from pathlib import Path

from cry.models import Category, Severity
from cry.scanners.sast import scan_directory, scan_file

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_detects_sql_injection() -> None:
    """Must detect SQL injection via f-string/concatenation."""
    findings = scan_file(FIXTURES_DIR / "vulnerable_app.py", FIXTURES_DIR)
    sqli_findings = [f for f in findings if f.cwe_id == "CWE-89"]
    assert len(sqli_findings) >= 1
    assert sqli_findings[0].severity == Severity.CRITICAL
    assert sqli_findings[0].category == Category.INJECTION


def test_detects_command_injection() -> None:
    """Must detect os.system and subprocess with shell=True."""
    findings = scan_file(FIXTURES_DIR / "vulnerable_app.py", FIXTURES_DIR)
    cmdi_findings = [f for f in findings if f.cwe_id == "CWE-78"]
    assert len(cmdi_findings) >= 1
    assert cmdi_findings[0].severity == Severity.CRITICAL


def test_detects_eval_usage() -> None:
    """Must detect dangerous eval() calls."""
    findings = scan_file(FIXTURES_DIR / "vulnerable_app.py", FIXTURES_DIR)
    eval_findings = [f for f in findings if f.cwe_id == "CWE-95"]
    assert len(eval_findings) >= 1


def test_detects_unsafe_deserialization() -> None:
    """Must detect pickle.loads()."""
    findings = scan_file(FIXTURES_DIR / "vulnerable_app.py", FIXTURES_DIR)
    deser_findings = [f for f in findings if f.cwe_id == "CWE-502"]
    assert len(deser_findings) >= 1


def test_detects_debug_mode() -> None:
    """Must detect debug mode enabled."""
    findings = scan_file(FIXTURES_DIR / "vulnerable_app.py", FIXTURES_DIR)
    debug_findings = [f for f in findings if f.cwe_id == "CWE-215"]
    assert len(debug_findings) >= 1


def test_detects_disabled_ssl() -> None:
    """Must detect verify=False."""
    findings = scan_file(FIXTURES_DIR / "vulnerable_app.py", FIXTURES_DIR)
    ssl_findings = [f for f in findings if f.cwe_id == "CWE-295"]
    assert len(ssl_findings) >= 1


def test_detects_cors_wildcard() -> None:
    """Must detect CORS wildcard '*'."""
    findings = scan_file(FIXTURES_DIR / "vulnerable_app.py", FIXTURES_DIR)
    cors_findings = [f for f in findings if f.cwe_id == "CWE-942"]
    assert len(cors_findings) >= 1


def test_detects_csrf_disabled() -> None:
    """Must detect CSRF protection disabled."""
    findings = scan_file(FIXTURES_DIR / "vulnerable_app.py", FIXTURES_DIR)
    csrf_findings = [f for f in findings if f.cwe_id == "CWE-352"]
    assert len(csrf_findings) >= 1


def test_safe_app_has_minimal_findings() -> None:
    """Safe app with correct practices should produce very few or zero SAST findings."""
    findings = scan_file(FIXTURES_DIR / "safe_app.py", FIXTURES_DIR)
    # No critical or high severity findings expected
    critical_high = [f for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
    assert len(critical_high) == 0


def test_scan_directory_finds_issues() -> None:
    """Scanning the fixtures directory should detect issues in vulnerable files."""
    findings = scan_directory(FIXTURES_DIR)
    assert len(findings) > 0
    for f in findings:
        assert f.tool == "cry-sast"
        assert f.file_path is not None
        assert f.line_start is not None


def test_yaml_load_vulnerable_fixture_reports_all_unsafe_shapes() -> None:
    """Must report missing, positional, keyword, multi-line, and from-import yaml.load shapes without dupes."""
    vuln_file = FIXTURES_DIR / "yaml_load_vulnerable.py"
    findings = scan_file(vuln_file, FIXTURES_DIR, include_tests_and_docs=True)
    deser = [f for f in findings if f.cwe_id == "CWE-502"]
    assert deser

    # Verify strict deduplication by (rule_id, file_path, line_start)
    keys = [(f.rule_id, f.file_path, f.line_start) for f in deser]
    assert len(keys) == len(set(keys)), f"Duplicate findings detected: {keys}"

    # Map expected first-line numbers dynamically from fixture labels
    source_lines = vuln_file.read_text(encoding="utf-8").splitlines()
    expected_calls = [
        "return yaml.load(raw)",
        "return yaml.load(",
        "a = yaml.load(raw, yaml.Loader)",
        "b = yaml.load(raw, yaml.FullLoader)",
        "c = yaml.load(raw, yaml.UnsafeLoader)",
        "d = yaml.load(raw, yaml.CLoader)",
        "e = yaml.load(raw, yaml.CFullLoader)",
        "f_pos = yaml.load(raw, custom_loader)",
        "a = yaml.load(raw, Loader=yaml.Loader)",
        "b = yaml.load(raw, Loader=yaml.FullLoader)",
        "c = yaml.load(raw, Loader=yaml.UnsafeLoader)",
        "d = yaml.load(raw, Loader=yaml.CLoader)",
        "e = yaml.load(raw, Loader=yaml.CFullLoader)",
        "pos_ml = yaml.load(",
        "kw_ml = yaml.load(",
        "a = load(raw)",
        "b = load(raw, FullLoader)",
        "c = load(raw, Loader=UnsafeLoader)",
        "d = load(raw, CLoader)",
        "e = load(",
        "f_kw = load(",
    ]
    expected_line_nums = {
        idx for idx, line in enumerate(source_lines, start=1) if line.strip() in expected_calls
    }
    assert len(expected_line_nums) == len(expected_calls)

    reported_lines = {f.line_start for f in deser if f.line_start is not None}
    missing = expected_line_nums - reported_lines
    assert not missing, f"Missed unsafe yaml.load lines: {sorted(missing)}"

    # Ambiguous custom_loader positional and bare `from yaml import load` stay example-only
    pos_custom_ln = next(
        idx
        for idx, line in enumerate(source_lines, start=1)
        if "f_pos = yaml.load(raw, custom_loader)" in line
    )
    bare_load_ln = next(
        idx for idx, line in enumerate(source_lines, start=1) if "b = load(raw, FullLoader)" in line
    )
    assert all(
        f.fix_kind == "example" for f in deser if f.line_start in (pos_custom_ln, bare_load_ln)
    )


def test_yaml_load_safe_fixture_produces_zero_findings() -> None:
    """Safe yaml.safe_load and SafeLoader/CSafeLoader variants must not be flagged."""
    safe_file = FIXTURES_DIR / "yaml_load_safe.py"
    findings = scan_file(safe_file, FIXTURES_DIR, include_tests_and_docs=True)
    assert findings == [], f"Unexpected findings in safe fixture: {findings}"


def test_unrelated_load_without_yaml_import_not_flagged(tmp_path: Path) -> None:
    """Bare load() without `from yaml import load` (e.g. json.load or custom helper) must not trigger CWE-502."""
    py_file = tmp_path / "loader_helper.py"
    py_file.write_text(
        "import json\n"
        "from json import load\n\n"
        "def custom_read(fp):\n"
        "    a = json.load(fp)\n"
        "    b = load(fp)\n"
        "    return a, b\n",
        encoding="utf-8",
    )
    findings = scan_file(py_file, tmp_path, include_tests_and_docs=True)
    assert [f for f in findings if f.cwe_id == "CWE-502"] == []


def test_python_logical_lines_multiline_and_backslash_deduped(tmp_path: Path) -> None:
    """Built-in and catalog SAST rules inspect Python multi-line/backslash statements without duplicates."""
    py_file = tmp_path / "multiline_cases.py"
    py_file.write_text(
        "import subprocess\n"
        "import jwt\n"
        "import sqlite3\n\n"
        "def bad_cases(cmd, token, uid, cur):\n"
        "    subprocess.run(\n"
        "        cmd,\n"
        "        shell=True,\n"
        "    )\n"
        "    claims = jwt.decode(\n"
        "        token,\n"
        "        verify=False,\n"
        "    )\n"
        "    query = (\n"
        '        "SELECT * FROM users WHERE id = "\n'
        "        + uid\n"
        "    )\n"
        "    cur.execute( \\\n"
        '        "SELECT * FROM users WHERE id = " \\\n'
        "        + uid \\\n"
        "    )\n"
        "    # Commented safe call inside multi-line parens must not match\n"
        "    ok = (\n"
        "        # subprocess.run(cmd, shell=True)\n"
        "        1 + 2\n"
        "    )\n"
        "    eval(\n"
        "        cmd\n"
        "    )\n"
        "    return claims, query, ok\n",
        encoding="utf-8",
    )

    findings = scan_file(py_file, tmp_path, include_tests_and_docs=True)

    # Deduplication by (rule_id, file_path, line_start)
    keys = [(f.rule_id, f.file_path, f.line_start) for f in findings]
    assert len(keys) == len(set(keys)), f"Duplicate findings: {keys}"

    # Built-in CRY-CMDI-001 at first line of subprocess.run( (line 6)
    cmdi = [f for f in findings if f.rule_id == "CRY-CMDI-001"]
    assert len(cmdi) == 1
    assert cmdi[0].line_start == 6
    assert cmdi[0].line_end == 9

    # Catalog rule sast-jwt-verification-disabled at first line of jwt.decode( (line 10)
    jwt_dis = [f for f in findings if f.rule_id == "sast-jwt-verification-disabled"]
    assert len(jwt_dis) == 1
    assert jwt_dis[0].line_start == 10
    assert jwt_dis[0].line_end == 13

    # Backslash-continued cur.execute( ... + uid ) at line 18
    sqli = [f for f in findings if f.rule_id == "CRY-SQLI-001"]
    assert any(f.line_start == 18 and f.line_end == 21 for f in sqli)

    # Multi-line eval( matching on line 27 must emit only once at line 27
    evals = [f for f in findings if f.rule_id == "CRY-EVAL-001"]
    assert len(evals) == 1
    assert evals[0].line_start == 27
