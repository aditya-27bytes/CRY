"""Tests for per-file scanner error isolation, report visibility, and CLI global exit code 3."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cry.cli import app
from cry.models import Finding
from cry.reporters.sarif import generate_sarif_dict
from cry.scanners import config_audit, dependencies, network_footprint, sast, secrets, taint
from cry.scanners.base import file_error_scope
from cry.scanners.sast import scan_file as scan_sast_file
from cry.scanners.secrets import scan_file as scan_secrets_file


def test_secrets_scanner_isolates_per_file_exception_and_reports_everywhere(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Forcing an exception in secrets scanner for one file isolates failure and surfaces in all reports."""
    proj = tmp_path / "proj"
    proj.mkdir()
    bad_file = proj / "bad_secret.py"
    vuln_file = proj / "vuln_app.py"
    bad_file.write_text("x = 1\n", encoding="utf-8")
    vuln_file.write_text('import os\nos.system("ls " + user_cmd)\n', encoding="utf-8")

    orig_scan_file = secrets.scan_file

    def _patched_secrets_scan_file(
        file_path: Path,
        base_dir: Path,
        include_tests_and_docs: bool = False,
        errors: list[str] | None = None,
    ) -> list[Finding]:
        if file_path.name == "bad_secret.py":
            raise RuntimeError("boom in secrets")
        return orig_scan_file(
            file_path,
            base_dir,
            include_tests_and_docs=include_tests_and_docs,
            errors=errors,
        )

    monkeypatch.setattr(secrets, "scan_file", _patched_secrets_scan_file)

    json_out = tmp_path / "report.json"
    md_out = tmp_path / "AUDIT.md"
    sarif_out = tmp_path / "results.sarif"

    runner = CliRunner()
    with caplog.at_level(logging.WARNING):
        res = runner.invoke(
            app,
            [
                "scan",
                str(proj),
                "--no-ai",
                "-o",
                str(json_out),
                "-m",
                str(md_out),
                "--sarif",
                str(sarif_out),
            ],
        )

    # Other file's blocker finding is still detected -> DONT_SHIP exit code 2
    assert res.exit_code == 2, res.output
    expected_msg = "could not analyze bad_secret.py: RuntimeError"
    assert expected_msg in res.output
    assert "DONT_SHIP (1 file could not be analyzed)" in res.output
    assert any(expected_msg in rec.message for rec in caplog.records)

    # JSON dedicated field & summary
    json_data = json.loads(json_out.read_text(encoding="utf-8"))
    assert json_data["verdict"] == "DONT_SHIP"
    assert json_data["file_errors"] == [expected_msg]
    assert json_data["file_errors_count"] == 1
    assert "DONT_SHIP (1 file could not be analyzed)" in json_data["summary"]
    assert any(b["finding"]["rule_id"] == "CRY-CMDI-001" for b in json_data["blockers"])

    # Markdown report
    md_text = md_out.read_text(encoding="utf-8")
    assert expected_msg in md_text
    assert "Files That Could Not Be Analyzed" in md_text

    # SARIF run property
    sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
    run_props = sarif_data["runs"][0]["properties"]
    assert run_props["fileErrors"] == [expected_msg]
    assert run_props["fileErrorsCount"] == 1


def test_clean_scan_with_file_errors_exits_zero_and_marks_verdict_ship_note(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When remaining files are clean, verdict is SHIP (exits 0) with unanalyzed-file notice."""
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "bad_a.py").write_text("a = 1\n", encoding="utf-8")
    (proj / "bad_b.py").write_text("b = 2\n", encoding="utf-8")
    (proj / "ok.py").write_text("c = 3\n", encoding="utf-8")

    orig_sast_scan_file = sast.scan_file

    def _patched_sast(
        file_path: Path,
        base_dir: Path,
        include_tests_and_docs: bool = False,
        notes: list[str] | None = None,
        errors: list[str] | None = None,
    ) -> list[Finding]:
        if file_path.name in ("bad_a.py", "bad_b.py"):
            raise ValueError("unexpected ast failure")
        return orig_sast_scan_file(
            file_path,
            base_dir,
            include_tests_and_docs=include_tests_and_docs,
            notes=notes,
            errors=errors,
        )

    monkeypatch.setattr(sast, "scan_file", _patched_sast)

    json_out = tmp_path / "report.json"
    runner = CliRunner()
    res = runner.invoke(app, ["scan", str(proj), "--no-ai", "-o", str(json_out)])

    assert res.exit_code == 0, res.output
    assert "SHIP (2 files could not be analyzed)" in res.output
    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["verdict"] == "SHIP"
    assert data["file_errors_count"] == 2
    assert len(data["file_errors"]) == 2
    assert "SHIP (2 files could not be analyzed)" in data["summary"]


def test_every_scanner_isolates_per_file_failures(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Secrets, SAST, Taint (Py & JS), Dependencies, Config Audit, and Network all isolate per-file exceptions."""
    proj = tmp_path / "proj"
    proj.mkdir()

    # 1. Taint (Python & JS)
    py_taint = proj / "py_taint.py"
    py_taint.write_text('open(request.args.get("p"))\n', encoding="utf-8")
    js_taint = proj / "js_taint.js"
    js_taint.write_text(
        "db.query(`SELECT * FROM u WHERE id = ${req.query.id}`);\n", encoding="utf-8"
    )

    def _boom_py_taint(*args: object, **kwargs: object) -> object:
        raise KeyError("py taint crash")

    def _boom_js_stmt(*args: object, **kwargs: object) -> object:
        raise RuntimeError("js taint crash")

    monkeypatch.setattr(sast, "analyze_taint_in_python", _boom_py_taint)
    monkeypatch.setattr(taint, "_process_js_statement", _boom_js_stmt)

    taint_errors: list[str] = []
    scan_sast_file(py_taint, proj, include_tests_and_docs=True, errors=taint_errors)
    # Trigger _process_js_statement by adding a preceding line in JS
    js_taint.write_text(
        "const id = req.query.id;\ndb.query(`SELECT * FROM u WHERE id = ${id}`);\n",
        encoding="utf-8",
    )
    scan_sast_file(js_taint, proj, include_tests_and_docs=True, errors=taint_errors)
    assert "could not analyze py_taint.py: KeyError" in taint_errors
    assert "could not analyze js_taint.js: RuntimeError" in taint_errors

    # 2. Dependencies (corrupt JSON root + valid requirements.txt continues)
    (proj / "package.json").write_text('["not-an-object"]', encoding="utf-8")
    (proj / "requirements.txt").write_text("requests==2.28.1\n", encoding="utf-8")
    dep_errors: list[str] = []
    dep_findings = dependencies.scan_dependencies(proj, errors=dep_errors)
    assert "could not analyze package.json: ValueError" in dep_errors
    assert any("requests" in f.title for f in dep_findings)

    # 3. Config Audit (one broken Dockerfile while .env/.gitignore still flagged)
    (proj / ".env").write_text("API_KEY=secret\n", encoding="utf-8")
    (proj / "Dockerfile").write_text("FROM python:3.11\n", encoding="utf-8")
    (proj / "bad.key").write_text("-----BEGIN RSA PRIVATE KEY-----\nabc\n", encoding="utf-8")

    orig_container = config_audit._scan_container_config_file

    def _patched_container(fp: Path, root: Path) -> list[Finding]:
        if fp.name == "Dockerfile":
            raise OSError("disk read glitch")
        return orig_container(fp, root)

    monkeypatch.setattr(config_audit, "_scan_container_config_file", _patched_container)
    cfg_errors: list[str] = []
    cfg_findings = config_audit.scan_configurations(proj, errors=cfg_errors)
    assert "could not analyze Dockerfile: OSError" in cfg_errors
    assert any("Missing .gitignore" in f.title for f in cfg_findings)

    # 4. Network code patterns (one file crashes while another continues)
    (proj / "bad_net.py").write_text('url = "http://example.org"\n', encoding="utf-8")
    (proj / "good_net.py").write_text('META = "169.254.169.254"\n', encoding="utf-8")

    orig_net = network_footprint.scan_file_network

    def _patched_net(
        fp: Path,
        base: Path,
        errors: list[str] | None = None,
    ) -> list[Finding]:
        if fp.name == "bad_net.py":
            raise TypeError("network regex crash")
        return orig_net(fp, base, errors=errors)

    monkeypatch.setattr(network_footprint, "scan_file_network", _patched_net)
    net_errors: list[str] = []
    net_findings = network_footprint.scan_network_code_patterns(
        proj,
        include_tests_and_docs=True,
        errors=net_errors,
    )
    assert "could not analyze bad_net.py: TypeError" in net_errors
    assert any("169.254.169.254" in f.title for f in net_findings)

    # 5. Secrets direct inner error via file_error_scope
    (proj / "bad_sec_inner.py").write_text("API_KEY = 'x'\n", encoding="utf-8")
    sec_errors: list[str] = []

    def _boom_entropy(_: str) -> float:
        raise RuntimeError("entropy")

    with file_error_scope(sec_errors, proj):
        monkeypatch.setattr(secrets, "_shannon_entropy", _boom_entropy)
        (proj / "bad_sec_inner.py").write_text(
            'api_key = "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"\n',
            encoding="utf-8",
        )
        scan_secrets_file(proj / "bad_sec_inner.py", proj)
    assert "could not analyze bad_sec_inner.py: RuntimeError" in sec_errors


def test_cli_global_error_handler_exits_three_and_hides_traceback_without_debug(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unhandled CLI exception must exit with code 3 and hide traceback unless --debug or CRY_DEBUG=1."""

    def _explode(*args: object, **kwargs: object) -> int:
        raise RuntimeError("internal crash test")

    monkeypatch.setattr("cry.cli.run_scan", _explode)
    monkeypatch.delenv("CRY_DEBUG", raising=False)

    runner = CliRunner()

    # 1. Without --debug: exit code 3, friendly message only, NO traceback
    res_plain = runner.invoke(app, ["scan", str(tmp_path), "--no-ai"])
    assert res_plain.exit_code == 3, res_plain.output
    assert "CRY hit an internal error; run with --debug for details" in res_plain.output
    assert "Traceback (most recent call last)" not in res_plain.output

    # 2. With --debug after subcommand: exit code 3 + full traceback
    res_debug_after = runner.invoke(app, ["scan", str(tmp_path), "--no-ai", "--debug"])
    assert res_debug_after.exit_code == 3
    assert "CRY hit an internal error; run with --debug for details" in res_debug_after.output
    assert "Traceback (most recent call last)" in res_debug_after.output
    assert "internal crash test" in res_debug_after.output

    # 3. With --debug before subcommand: exit code 3 + full traceback
    res_debug_before = runner.invoke(app, ["--debug", "scan", str(tmp_path), "--no-ai"])
    assert res_debug_before.exit_code == 3
    assert "Traceback (most recent call last)" in res_debug_before.output

    # 4. With CRY_DEBUG=1 environment variable: exit code 3 + full traceback
    monkeypatch.setenv("CRY_DEBUG", "1")
    res_env = runner.invoke(app, ["scan", str(tmp_path), "--no-ai"])
    assert res_env.exit_code == 3
    assert "Traceback (most recent call last)" in res_env.output


def test_sarif_always_exposes_file_errors_run_property(tmp_path: Path) -> None:
    """generate_sarif_dict populates runs[0].properties.fileErrors even on direct model calls."""
    from cry.models import Verdict, VerdictReport

    rep = VerdictReport(
        verdict=Verdict.SHIP,
        summary="Clean except 1 error",
        target=str(tmp_path),
        file_errors=["could not analyze broken.py: RuntimeError"],
        file_errors_count=1,
    )
    sarif = generate_sarif_dict(rep)
    assert sarif["runs"][0]["properties"]["fileErrors"] == [
        "could not analyze broken.py: RuntimeError"
    ]
    assert sarif["runs"][0]["properties"]["fileErrorsCount"] == 1


def test_fix_first_exit_code_one_preserved_with_file_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exit code 1 stays reserved for FIX_FIRST (--fail-on warning) even when a file errors."""
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "bad.py").write_text("x = 1\n", encoding="utf-8")
    (proj / "warn.py").write_text(
        "import requests\nrequests.get(u, verify=False)\n", encoding="utf-8"
    )

    orig_sast = sast.scan_file

    def _patched_sast(
        file_path: Path,
        base_dir: Path,
        include_tests_and_docs: bool = False,
        notes: list[str] | None = None,
        errors: list[str] | None = None,
    ) -> list[Finding]:
        if file_path.name == "bad.py":
            raise RuntimeError("broken bad file")
        return orig_sast(
            file_path,
            base_dir,
            include_tests_and_docs=include_tests_and_docs,
            notes=notes,
            errors=errors,
        )

    monkeypatch.setattr(sast, "scan_file", _patched_sast)
    runner = CliRunner()
    res = runner.invoke(app, ["scan", str(proj), "--no-ai", "--fail-on", "warning"])
    assert res.exit_code == 1, res.output
    assert "FIX_FIRST (1 file could not be analyzed)" in res.output


@pytest.mark.parametrize(
    ("other_name", "other_source", "fail_on", "expected_exit", "expected_verdict_note"),
    [
        ("ok.py", "c = 3\n", "blocker", 0, "SHIP (1 file could not be analyzed)"),
        (
            "warn.py",
            "import requests\nrequests.get(u, verify=False)\n",
            "warning",
            1,
            "FIX_FIRST (1 file could not be analyzed)",
        ),
        (
            "vuln.py",
            'import os\nos.system("ls " + user_cmd)\n',
            "blocker",
            2,
            "DONT_SHIP (1 file could not be analyzed)",
        ),
    ],
)
def test_unanalyzed_verdict_notice_never_wraps_at_80_columns(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    other_name: str,
    other_source: str,
    fail_on: str,
    expected_exit: int,
    expected_verdict_note: str,
) -> None:
    """All verdict notices for unanalyzed files stay on one unbroken line at CI 80-column width."""
    monkeypatch.setenv("COLUMNS", "80")
    monkeypatch.setenv("LINES", "24")

    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "bad.py").write_text("x = 1\n", encoding="utf-8")
    (proj / other_name).write_text(other_source, encoding="utf-8")

    orig_sast = sast.scan_file

    def _patched_sast(
        file_path: Path,
        base_dir: Path,
        include_tests_and_docs: bool = False,
        notes: list[str] | None = None,
        errors: list[str] | None = None,
    ) -> list[Finding]:
        if file_path.name == "bad.py":
            raise RuntimeError("broken bad file")
        return orig_sast(
            file_path,
            base_dir,
            include_tests_and_docs=include_tests_and_docs,
            notes=notes,
            errors=errors,
        )

    monkeypatch.setattr(sast, "scan_file", _patched_sast)
    runner = CliRunner()
    res = runner.invoke(app, ["scan", str(proj), "--no-ai", "--fail-on", fail_on])
    assert res.exit_code == expected_exit, res.output
    assert expected_verdict_note in res.output
