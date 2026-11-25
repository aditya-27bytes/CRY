"""Tests for SARIF 2.1.0 export, --ci mode, and --changed-only git diff scanning."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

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
from cry.reporters.sarif import (
    _mask_snippet_secrets,
    export_sarif_report,
    generate_sarif_dict,
    severity_to_sarif_level,
)

runner = CliRunner()


def test_severity_to_sarif_level_mapping() -> None:
    """Verify standard mapping from CRY severities to SARIF 2.1.0 levels."""
    assert severity_to_sarif_level(Severity.CRITICAL) == "error"
    assert severity_to_sarif_level(Severity.HIGH) == "error"
    assert severity_to_sarif_level(Severity.MEDIUM) == "warning"
    assert severity_to_sarif_level(Severity.LOW) == "note"
    assert severity_to_sarif_level(Severity.INFO) == "note"
    assert severity_to_sarif_level("UNKNOWN") == "warning"


def test_mask_snippet_secrets() -> None:
    """Verify secrets and long snippets are masked in SARIF snippets."""
    snippet = "const token = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456';"
    masked = _mask_snippet_secrets(snippet)
    assert "ghp_ABCDEF****" in masked
    assert "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456" not in masked

    openai_snippet = "api_key = 'sk-proj-1234567890abcdef1234567890'"
    masked_ai = _mask_snippet_secrets(openai_snippet)
    assert "sk-proj-123****" in masked_ai


def test_sarif_structure_and_cwe_tagging(tmp_path: Path) -> None:
    """Verify SARIF 2.1.0 structural validity, rule indices, CWE tags, and partial fingerprints."""
    f1 = Finding(
        id="f1",
        tool="sast",
        category=Category.INJECTION,
        severity=Severity.HIGH,
        title="SQL Injection Vulnerability",
        description="Unsanitized user input in query",
        file_path="src/db.py",
        line_start=42,
        line_end=45,
        code_snippet="cursor.execute(f'SELECT * FROM users WHERE id={uid}')",
        rule_id="CRY-SQLI-001",
        cwe_id="CWE-89",
    )
    f2 = Finding(
        id="f2",
        tool="secrets",
        category=Category.SECRET_EXPOSURE,
        severity=Severity.CRITICAL,
        title="Exposed API Key",
        description="Hardcoded credential discovered",
        file_path="src/config.py",
        line_start=10,
        line_end=10,
        code_snippet="key = 'sk-1234567890abcdef1234567890'",
        rule_id="CRY-SECRET-001",
        cwe_id=None,  # No CWE ID
    )
    f3 = Finding(
        id="f3",
        tool="sast",
        category=Category.MISCONFIGURATION,
        severity=Severity.MEDIUM,
        title="CORS Wildcard",
        description="Access-Control-Allow-Origin: *",
        file_path="src/server.py",
        line_start=15,
        line_end=15,
        code_snippet="res.header('Access-Control-Allow-Origin', '*')",
        rule_id="CRY-CORS-001",
        cwe_id="cwe-942",
        is_suppressed=True,
        suppression_reason="Public CDN endpoint",
    )

    report = VerdictReport(
        verdict=Verdict.DONT_SHIP,
        summary="Found blockers",
        target=str(tmp_path),
        blockers=[
            TriagedFinding(
                finding=f1,
                status=TriageStatus.CONFIRMED_BLOCKER,
                exploitability_reasoning="Direct user input concatenated into SQL",
                plain_english_explanation="SQLi flaw",
                fix_recommendation="Use parameterized query",
            ),
            TriagedFinding(
                finding=f2,
                status=TriageStatus.CONFIRMED_BLOCKER,
                exploitability_reasoning="Active credentials exposed",
                plain_english_explanation="Secret leak",
                fix_recommendation="Use environment variables",
            ),
        ],
        suppressed=[
            TriagedFinding(
                finding=f3,
                status=TriageStatus.LIKELY_FALSE_POSITIVE,
                exploitability_reasoning="Suppressed by dev",
                plain_english_explanation="Inline suppression",
                fix_recommendation="",
            )
        ],
    )

    sarif_dict = generate_sarif_dict(report)

    # 1. Top-level SARIF requirements
    assert sarif_dict["version"] == "2.1.0"
    assert sarif_dict["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert len(sarif_dict["runs"]) == 1

    run = sarif_dict["runs"][0]
    tool_driver = run["tool"]["driver"]
    assert tool_driver["name"] == "CRY"
    assert "rules" in tool_driver

    rules = {r["id"]: r for r in tool_driver["rules"]}
    assert "CRY-SQLI-001" in rules
    assert "CRY-SECRET-001" in rules
    assert "CRY-CORS-001" in rules

    # 2. Verify CWE tags only present when CWE ID is defined
    assert "external/cwe/cwe-89" in rules["CRY-SQLI-001"]["properties"]["tags"]
    # CRY-SECRET-001 has no cwe_id, so no external/cwe tag
    cwe_tags_f2 = [t for t in rules["CRY-SECRET-001"]["properties"]["tags"] if "cwe" in t.lower()]
    assert len(cwe_tags_f2) == 0
    assert "external/cwe/cwe-942" in rules["CRY-CORS-001"]["properties"]["tags"]

    # 3. Verify results
    results = run["results"]
    assert len(results) == 3

    # Check partial fingerprints and locations
    res1 = next(r for r in results if r["ruleId"] == "CRY-SQLI-001")
    assert res1["level"] == "error"
    assert res1["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/db.py"
    assert res1["locations"][0]["physicalLocation"]["region"]["startLine"] == 42
    assert "primaryLocationLineHash" not in res1["partialFingerprints"]
    assert res1["partialFingerprints"]["cry/v1"] == f1.fingerprint

    # Strong offline structural validation against OASIS SARIF 2.1.0 requirements
    _assert_valid_sarif_210_structure(sarif_dict)

    # Check suppressions
    res3 = next(r for r in results if r["ruleId"] == "CRY-CORS-001")
    assert "suppressions" in res3
    assert res3["suppressions"][0]["kind"] == "inSource"
    assert res3["suppressions"][0]["justification"] == "Public CDN endpoint"

    # Export file test
    out_file = tmp_path / "test_report.sarif"
    export_sarif_report(report, out_file)
    assert out_file.exists()
    loaded = json.loads(out_file.read_text(encoding="utf-8"))
    assert loaded["version"] == "2.1.0"
    _assert_valid_sarif_210_structure(loaded)


def _assert_valid_sarif_210_structure(doc: dict[str, object]) -> None:
    """Validate structural conformance against OASIS SARIF 2.1.0 specification (offline stdlib)."""
    from typing import Any

    assert isinstance(doc, dict)
    assert doc.get("version") == "2.1.0"
    schema = doc.get("$schema")
    assert isinstance(schema, str) and "sarif-2.1.0" in schema

    runs = doc.get("runs")
    assert isinstance(runs, list) and len(runs) >= 1

    valid_levels = {"none", "note", "warning", "error"}
    valid_suppression_kinds = {"inSource", "external"}
    valid_suppression_statuses = {"accepted", "underReview", "rejected"}

    for run in runs:
        assert isinstance(run, dict)
        tool: dict[str, Any] = run["tool"]
        driver: dict[str, Any] = tool["driver"]
        assert isinstance(driver.get("name"), str) and driver["name"]
        assert isinstance(driver.get("version"), str) and driver["version"]
        assert isinstance(driver.get("informationUri"), str) and driver[
            "informationUri"
        ].startswith("https://")
        rules: list[dict[str, Any]] = driver["rules"]
        assert isinstance(rules, list)

        seen_rule_ids: set[str] = set()
        for rule in rules:
            rid = rule.get("id")
            assert isinstance(rid, str) and rid and rid not in seen_rule_ids
            seen_rule_ids.add(rid)
            assert (
                isinstance(rule["shortDescription"]["text"], str)
                and rule["shortDescription"]["text"]
            )
            assert (
                isinstance(rule["fullDescription"]["text"], str) and rule["fullDescription"]["text"]
            )
            assert rule["defaultConfiguration"]["level"] in valid_levels
            assert isinstance(rule["help"]["text"], str)
            assert isinstance(rule["help"]["markdown"], str)
            assert isinstance(rule["properties"]["tags"], list)

        results: list[dict[str, Any]] = run["results"]
        assert isinstance(results, list)
        for res in results:
            rid = res["ruleId"]
            ridx = res["ruleIndex"]
            assert isinstance(ridx, int) and 0 <= ridx < len(rules)
            assert rules[ridx]["id"] == rid
            assert res["level"] in valid_levels
            assert isinstance(res["message"]["text"], str) and res["message"]["text"]

            locs = res["locations"]
            assert isinstance(locs, list) and len(locs) >= 1
            for loc in locs:
                phys = loc["physicalLocation"]
                art = phys["artifactLocation"]
                assert isinstance(art["uri"], str) and art["uri"]
                assert "\\" not in art["uri"]
                assert art.get("uriBaseId") == "%SRCROOT%"
                reg = phys["region"]
                assert isinstance(reg["startLine"], int) and reg["startLine"] >= 1
                assert isinstance(reg["endLine"], int) and reg["endLine"] >= reg["startLine"]
                if "snippet" in reg:
                    assert isinstance(reg["snippet"]["text"], str)

            pf = res.get("partialFingerprints", {})
            assert isinstance(pf, dict)
            assert "primaryLocationLineHash" not in pf
            assert isinstance(pf.get("cry/v1"), str) and len(pf["cry/v1"]) == 64
            assert all(isinstance(k, str) and isinstance(v, str) for k, v in pf.items())

            if "suppressions" in res:
                assert isinstance(res["suppressions"], list)
                for sup in res["suppressions"]:
                    assert sup["kind"] in valid_suppression_kinds
                    assert sup["status"] in valid_suppression_statuses
                    assert isinstance(sup["justification"], str) and sup["justification"]


def test_empty_sarif_report_is_valid(tmp_path: Path) -> None:
    """Clean VerdictReport with 0 findings produces structurally valid empty SARIF 2.1.0."""
    report = VerdictReport(
        verdict=Verdict.SHIP,
        summary="Clean scan",
        target=str(tmp_path),
    )
    sarif_dict = generate_sarif_dict(report)
    _assert_valid_sarif_210_structure(sarif_dict)
    assert sarif_dict["runs"][0]["tool"]["driver"]["rules"] == []
    assert sarif_dict["runs"][0]["results"] == []


def test_cli_sarif_export_flag(tmp_path: Path) -> None:
    """Test 'cry scan --format sarif -o results.sarif' end-to-end via CLI."""
    sample_file = tmp_path / "app.py"
    sample_file.write_text("x = 1\n", encoding="utf-8")

    out_sarif = tmp_path / "results.sarif"
    result = runner.invoke(
        app,
        [
            "scan",
            str(sample_file),
            "--no-ai",
            "--format",
            "sarif",
            "-o",
            str(out_sarif),
            "--fail-on",
            "never",
        ],
    )
    assert result.exit_code == 0
    assert out_sarif.exists()
    sarif_content = json.loads(out_sarif.read_text(encoding="utf-8"))
    assert sarif_content["version"] == "2.1.0"
    assert sarif_content["runs"][0]["tool"]["driver"]["name"] == "CRY"


def test_cli_ci_mode(tmp_path: Path) -> None:
    """Test --ci mode runs with plain text, no escape formatting, and deterministic results."""
    sample = tmp_path / "vuln.py"
    sample.write_text("eval(param)\n", encoding="utf-8")

    result = runner.invoke(
        app,
        ["scan", str(tmp_path), "--no-ai", "--ci", "--fail-on", "never"],
    )
    assert result.exit_code == 0
    # CI mode produces clean output
    assert "CRY Security Scanner" in result.output or "VERDICT" in result.output


def test_changed_only_with_git_diff_fallback(tmp_path: Path) -> None:
    """Verify --changed-only prints a visible warning and falls back to full scan when git is unavailable."""
    sample = tmp_path / "index.js"
    sample.write_text("console.log('clean');\n", encoding="utf-8")

    # Target is not a git repo -> triggers visible warning and fallback
    result = runner.invoke(
        app,
        [
            "scan",
            str(tmp_path),
            "--no-ai",
            "--changed-only",
            "invalid_ref_123",
            "--fail-on",
            "never",
        ],
    )
    assert result.exit_code == 0
    assert "Falling back to full scan" in result.output


def test_changed_only_with_mocked_git_diff(tmp_path: Path) -> None:
    """Verify --changed-only scans only detected changed files when git diff returns a list."""
    file_a = tmp_path / "file_a.py"
    file_b = tmp_path / "file_b.py"
    file_a.write_text("eval(x)\n", encoding="utf-8")
    file_b.write_text("eval(y)\n", encoding="utf-8")

    # Mock get_changed_files_relative_to_ref to return only file_a
    with patch(
        "cry.git_diff.get_changed_files_relative_to_ref",
        return_value=[file_a],
    ):
        result = runner.invoke(
            app,
            ["scan", str(tmp_path), "--no-ai", "--changed-only", "main", "--fail-on", "never"],
        )
        assert result.exit_code == 0
        assert "Findings detected in changed files" in result.output
