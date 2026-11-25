"""Unit tests for the real-application benchmark harness, manifest, and privacy path protection."""

import getpass
import json
import tempfile
from pathlib import Path
from typing import Any

from cry import __version__
from evals.real_apps.runner import (
    MANIFEST_PATH,
    evaluate_real_app,
    load_real_apps_manifest,
    sanitize_display_path,
)


def test_manifest_schema_and_validity() -> None:
    """Ensure manifest.json is well-formed with regression snapshots and independent ground truth."""
    manifest = load_real_apps_manifest(MANIFEST_PATH)
    assert manifest["benchmark_suite"] == "real_apps"
    assert manifest["version"] == __version__
    assert len(manifest["targets"]) >= 1

    nodegoat = next(t for t in manifest["targets"] if t["name"] == "OWASP NodeGoat")
    assert nodegoat["pinned_commit"]
    assert nodegoat["repo_url"] == "https://github.com/OWASP/NodeGoat.git"

    # Regression snapshot check
    reg = nodegoat.get("regression_snapshot", nodegoat)
    assert reg["expected_totals"]["blockers"] == 7
    assert reg["expected_totals"]["warnings"] == 4
    assert len(reg["expected_blocker_files"]) >= 4
    assert len(reg["expected_warning_files"]) >= 4
    assert "README.md" in reg["expected_clean_files"]

    # Independent ground truth check
    gt = nodegoat.get("ground_truth", [])
    assert len(gt) >= 16
    confirmed = [item for item in gt if item.get("status") == "confirmed"]
    unconfirmed = [item for item in gt if item.get("status") != "confirmed"]
    assert len(confirmed) == 16
    assert len(unconfirmed) == 1
    # Check key confirmed vulnerabilities from code review
    assert any(c["cwe_id"] == "CWE-352" for c in confirmed)  # CSRF in server.js
    assert any(c["cwe_id"] == "CWE-693" for c in confirmed)  # Helmet in server.js
    assert any(c["cwe_id"] == "CWE-1004" for c in confirmed)  # Session cookie in server.js
    assert any(c["cwe_id"] == "CWE-639" for c in confirmed)  # Allocations IDOR
    assert any(c["cwe_id"] == "CWE-95" for c in confirmed)  # Contributions eval
    assert any(c["cwe_id"] == "CWE-943" for c in confirmed)  # Allocations NoSQL


def test_evaluate_real_app_mock_repo_matching_expectations(tmp_path: Path) -> None:
    """Ensure evaluate_real_app reports passed=True when regression expectations match and computes recall."""
    # Create mock target files
    cert_dir = tmp_path / "artifacts" / "cert"
    cert_dir.mkdir(parents=True)
    (cert_dir / "server.key").write_text(
        "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n", encoding="utf-8"
    )

    dao_dir = tmp_path / "app" / "data"
    dao_dir.mkdir(parents=True)
    (dao_dir / "allocations-dao.js").write_text(
        "allocations.find({ $where: 'this.userId == ' + uid });\n", encoding="utf-8"
    )

    routes_dir = tmp_path / "app" / "routes"
    routes_dir.mkdir(parents=True)
    (routes_dir / "contributions.js").write_text(
        "const a = eval(req.body.a);\nconst b = eval(req.body.b);\nconst c = eval(req.body.c);\n",
        encoding="utf-8",
    )
    (routes_dir / "research.js").write_text(
        "const url = req.query.url;\nreturn needle.get(url, cb);\n", encoding="utf-8"
    )
    (routes_dir / "index.js").write_text("return res.redirect(req.query.url);\n", encoding="utf-8")

    # Clean file
    (tmp_path / "README.md").write_text(
        "# Mock Project\nSafe documentation text.\n", encoding="utf-8"
    )

    empty_checks: list[dict[str, Any]] = []
    mock_target_config: dict[str, Any] = {
        "name": "Mock App",
        "pinned_commit": "mock123",
        "expected_totals": {"blockers": 6, "warnings": 1},
        "expected_blocker_files": [
            "artifacts/cert/server.key",
            "app/data/allocations-dao.js",
            "app/routes/contributions.js",
            "app/routes/research.js",
        ],
        "expected_warning_files": ["app/routes/index.js"],
        "expected_clean_files": ["README.md"],
        "finding_checks": empty_checks,
        "ground_truth": [
            {
                "id": "GT-1",
                "name": "Private Key",
                "file": "artifacts/cert/server.key",
                "cwe_id": "CWE-321",
                "line_start": 1,
                "line_end": 10,
                "status": "confirmed",
            },
            {
                "id": "GT-2",
                "name": "Missing Rule",
                "file": "server.js",
                "cwe_id": "CWE-352",
                "line_start": 1,
                "line_end": 10,
                "status": "confirmed",
            },
        ],
    }

    result = evaluate_real_app(mock_target_config, tmp_path)
    assert result["passed"] is True
    assert len(result["diffs"]) == 0
    assert result["actual_totals"]["blockers"] == 6
    assert result["actual_totals"]["warnings"] == 1

    gt = result["ground_truth_evaluation"]
    assert gt["confirmed_count"] == 2
    assert gt["found_count"] == 1
    assert gt["missed_count"] == 1
    assert gt["recall_percent"] == 50.0


def test_evaluate_real_app_detects_diffs_when_expectations_violated(tmp_path: Path) -> None:
    """Ensure evaluate_real_app detects regression diffs when expected blocker files are missing."""
    (tmp_path / "README.md").write_text(
        "mongodb://user:pass@localhost:27017/db\n", encoding="utf-8"
    )

    empty_warnings: list[str] = []
    mock_target_config: dict[str, Any] = {
        "name": "Violating App",
        "pinned_commit": "mock456",
        "expected_totals": {"blockers": 2, "warnings": 0},
        "expected_blocker_files": ["app/data/allocations-dao.js"],
        "expected_warning_files": empty_warnings,
        "expected_clean_files": ["README.md"],
        "ground_truth": [],
    }

    result = evaluate_real_app(mock_target_config, tmp_path)
    assert result["passed"] is False
    assert len(result["diffs"]) > 0
    assert any("MISSING BLOCKER FILE" in d for d in result["diffs"])


def test_privacy_no_absolute_paths_or_username(tmp_path: Path) -> None:
    """Ensure benchmark runner output and results JSON contain no local paths or environment usernames."""
    user = getpass.getuser()

    # Test sanitize_display_path utility
    win_path = f"C:\\Users\\{user}\\AppData\\Local\\Temp\\nodegoat\\server.js"
    clean_win = sanitize_display_path(win_path)
    assert "C:" not in clean_win
    assert "Users" not in clean_win
    if user:
        assert user not in clean_win

    unix_path = f"/home/{user}/projects/nodegoat/server.js"
    clean_unix = sanitize_display_path(unix_path)
    assert "/home/" not in clean_unix
    if user:
        assert user not in clean_unix

    # Run evaluate_real_app on mock repo and inspect serialized JSON
    mock_target_config: dict[str, Any] = {
        "name": "Privacy Test App",
        "pinned_commit": "abc1234",
        "expected_totals": {"blockers": 0, "warnings": 0},
        "ground_truth": [],
    }
    result = evaluate_real_app(mock_target_config, tmp_path)
    serialized = json.dumps(result)

    assert "C:\\" not in serialized
    assert "/home/" not in serialized
    assert "/Users/" not in serialized
    if user:
        assert user not in serialized


def test_real_apps_runner_end_to_end_on_cached_nodegoat() -> None:
    """If OWASP NodeGoat is cached locally, verify regression snapshot matches and recall is computed."""
    nodegoat_temp = Path(tempfile.gettempdir()) / "nodegoat"
    if not (nodegoat_temp / ".git").is_dir():
        return

    manifest = load_real_apps_manifest()
    nodegoat_target = next(t for t in manifest["targets"] if t["name"] == "OWASP NodeGoat")

    result = evaluate_real_app(nodegoat_target, nodegoat_temp)
    # 1. Regression snapshot verification
    assert result["passed"] is True
    assert result["actual_totals"]["blockers"] == 7
    assert result["actual_totals"]["warnings"] == 4
    assert len(result["diffs"]) == 0

    # 2. Independent ground-truth verification
    gt = result["ground_truth_evaluation"]
    assert gt["confirmed_count"] == 16
    assert gt["found_count"] == 5
    assert gt["missed_count"] == 11
    assert gt["recall_percent"] == 31.25
    assert len(gt["unconfirmed_items"]) == 1
