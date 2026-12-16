"""Tests for the SAST code pattern scanner."""

import logging
import sys
import tokenize
from collections.abc import Callable
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cry.cli import app
from cry.models import Category, Severity
from cry.scanners import sast as sast_module
from cry.scanners.sast import detect_unscanned_languages, scan_directory, scan_file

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


_MALFORMED_PYTHON_FIXTURES: list[tuple[str, bytes, bool]] = [
    (
        "tabs.py",
        b'if True:\n\tx = 1\n        y = 2\nos.system("ls " + input())\n',
        # Python 3.12+ tokenize tracks tab-vs-space mixing (TabError); 3.11 treats \t == 8 spaces.
        sys.version_info >= (3, 12),
    ),
    (
        "bad_dedent.py",
        b'def handler():\n    x = 1\n  y = 2\nos.system("ls " + input())\n',
        True,
    ),
    (
        "unterminated_bracket.py",
        b'items = [\n    1,\nos.system("ls " + input())\n',
        True,
    ),
    (
        "unterminated_string.py",
        b'msg = """unterminated\nos.system("ls " + input())\n',
        True,
    ),
    (
        "unterminated_single_quote.py",
        b'msg = "unterminated\nos.system("ls " + input())\n',
        False,
    ),
    (
        "nul_byte.py",
        b'x = 1\x00\nyaml.load(raw)\x00\nos.system("ls " + input())\n',
        True,
    ),
    (
        "invalid_utf8.py",
        b'# bad utf8: \xff\xfe\xfd\nos.system("ls " + input())\n',
        False,
    ),
    (
        "latin1.py",
        b'# -*- coding: latin-1 -*-\ncity = "Montr\xe9al"\nos.system("ls " + input())\n',
        False,
    ),
    (
        "python2_legacy.py",
        (
            b"import os\n"
            b'print "hello py2"\n'
            b"val = `123`\n"
            b"perm = 0777\n"
            b"try:\n"
            b"    x = 1\n"
            b"except Exception, e:\n"
            b"    x = 2\n"
            b'os.system("ls " + input())\n'
        ),
        False,
    ),
]


@pytest.fixture(
    params=_MALFORMED_PYTHON_FIXTURES, ids=[item[0] for item in _MALFORMED_PYTHON_FIXTURES]
)
def malformed_python_fixture(
    request: pytest.FixtureRequest, tmp_path: Path
) -> tuple[Path, Path, bool]:
    """Create each malformed or legacy Python input as an isolated file fixture."""
    filename, content_bytes, expect_fallback_note = request.param
    target = tmp_path / filename
    target.write_bytes(content_bytes)
    return tmp_path, target, expect_fallback_note


def test_malformed_python_fixtures_complete_and_report_findings(
    malformed_python_fixture: tuple[Path, Path, bool],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Tokenizer/parser failures must fall back to per-line SAST rules and emit a note when unavailable."""
    base_dir, file_path, expect_fallback_note = malformed_python_fixture
    notes: list[str] = []

    with caplog.at_level(logging.WARNING, logger="cry.scanners.sast"):
        findings = scan_directory(base_dir, include_tests_and_docs=True, notes=notes)

    cmdi = [f for f in findings if f.rule_id == "CRY-CMDI-001"]
    assert cmdi, f"Expected CRY-CMDI-001 finding in {file_path.name}, got {findings}"
    assert cmdi[0].file_path == file_path.name

    if expect_fallback_note:
        assert any(file_path.name in n and "logical-line" in n.lower() for n in notes), (
            f"Expected logical-line fallback note for {file_path.name}, got notes={notes}"
        )
        assert any(file_path.name in rec.message for rec in caplog.records)


def test_empty_python_file_fixture_completes_cleanly(tmp_path: Path) -> None:
    """Scanning an empty Python file must succeed with zero findings and no errors."""
    empty_file = tmp_path / "empty.py"
    empty_file.write_text("", encoding="utf-8")
    notes: list[str] = []

    findings = scan_file(empty_file, tmp_path, include_tests_and_docs=True, notes=notes)
    assert findings == []
    assert notes == []


def test_unterminated_bracket_does_not_suppress_yaml_load_finding(tmp_path: Path) -> None:
    """Falling back to per-line matching must never suppress per-line yaml.load findings."""
    target = tmp_path / "broken_yaml.py"
    target.write_text("items = [\n    1,\nyaml.load(raw)\n", encoding="utf-8")
    notes: list[str] = []

    findings = scan_file(target, tmp_path, include_tests_and_docs=True, notes=notes)
    assert any(f.cwe_id == "CWE-502" for f in findings)
    assert any("broken_yaml.py" in n for n in notes)


@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda: tokenize.TokenError("bad token", (1, 0)),
        lambda: IndentationError("bad dedent"),
        lambda: TabError("mixed tabs and spaces"),
        lambda: SyntaxError("invalid syntax"),
        lambda: ValueError("source code string cannot contain null bytes"),
        lambda: UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid byte"),
        lambda: RuntimeError("unexpected tokenizer failure"),
    ],
)
def test_logical_line_exception_fallback_records_note(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    exc_factory: Callable[[], Exception],
) -> None:
    """Any exception raised during logical-line construction falls back cleanly and records a note."""
    target = tmp_path / "sample.py"
    target.write_text('import os\nos.system("ls " + input())\n', encoding="utf-8")

    def _boom(*args: object, **kwargs: object) -> object:
        raise exc_factory()

    monkeypatch.setattr(sast_module, "_extract_python_logical_statements", _boom)
    notes: list[str] = []
    with caplog.at_level(logging.WARNING, logger="cry.scanners.sast"):
        findings = scan_file(target, tmp_path, include_tests_and_docs=True, notes=notes)

    assert any(f.rule_id == "CRY-CMDI-001" for f in findings)
    assert len(notes) == 1
    assert "sample.py" in notes[0]
    assert "logical-line" in notes[0].lower()
    assert any("sample.py" in rec.message for rec in caplog.records)


def test_php_only_project_reports_unscanned_language(tmp_path: Path) -> None:
    """Regression L01: a PHP-only project must be detected as having no scannable source."""
    (tmp_path / "index.php").write_text(
        '<?php\n$id = $_GET["id"];\n$r = mysql_query("SELECT * FROM users WHERE id = " . $id);\n',
        encoding="utf-8",
    )
    langs = detect_unscanned_languages(tmp_path)
    assert langs == {"PHP"}


def test_java_only_project_reports_unscanned_language(tmp_path: Path) -> None:
    """Regression L02: a Java-only project must be detected as having no scannable source."""
    (tmp_path / "App.java").write_text("public class App {}\n", encoding="utf-8")
    langs = detect_unscanned_languages(tmp_path)
    assert langs == {"Java"}


def test_mixed_python_and_php_project_is_not_flagged_as_unscanned(tmp_path: Path) -> None:
    """A project with real Python source must not trigger the partial-coverage gate."""
    (tmp_path / "app.py").write_text("import os\nos.system(input())\n", encoding="utf-8")
    (tmp_path / "legacy.php").write_text('<?php\necho "hi";\n', encoding="utf-8")
    assert detect_unscanned_languages(tmp_path) == set()


def test_vendor_php_under_node_modules_is_not_counted(tmp_path: Path) -> None:
    """Unsupported-language files inside excluded vendor directories must not be counted."""
    vendor_dir = tmp_path / "node_modules" / "some-pkg"
    vendor_dir.mkdir(parents=True)
    (vendor_dir / "legacy.php").write_text('<?php\necho "hi";\n', encoding="utf-8")
    assert detect_unscanned_languages(tmp_path) == set()


def test_python2_print_statement_is_labeled(tmp_path: Path) -> None:
    """Regression L10: a bare Python 2 `print` statement is labeled as legacy Python 2 syntax."""
    py2_file = tmp_path / "py2.py"
    py2_file.write_text('print "hello"\n', encoding="utf-8")
    findings = scan_file(py2_file, tmp_path)
    assert any("python 2" in f.title.lower() for f in findings)


def test_python3_print_call_is_not_labeled(tmp_path: Path) -> None:
    """A normal Python 3 print() call must not be mislabeled as legacy Python 2 syntax."""
    py3_file = tmp_path / "py3.py"
    py3_file.write_text('print("hello")\n', encoding="utf-8")
    findings = scan_file(py3_file, tmp_path)
    assert not any("python 2" in f.title.lower() for f in findings)


def test_cli_scan_tabs_py_reproduction_exits_blocker_and_writes_report(tmp_path: Path) -> None:
    """Exact Review Finding #1 reproduction: mixed tabs/spaces completes with DONT_SHIP (exit 2) and report."""
    (tmp_path / "tabs.py").write_text(
        'if True:\n\tx = 1\n        y = 2\nos.system("ls " + input())\n',
        encoding="utf-8",
    )
    report_path = tmp_path / "report.json"

    runner = CliRunner()
    result = runner.invoke(app, ["scan", str(tmp_path), "--no-ai", "-o", str(report_path)])

    assert result.exit_code == 2, result.output
    assert report_path.is_file()
    report_text = report_path.read_text(encoding="utf-8")
    assert "DONT_SHIP" in report_text
    assert "CRY-CMDI-001" in report_text
