"""Tests for GitHub Action (action.yml) and pre-commit hook (.pre-commit-hooks.yaml)."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from cry.cli import app

runner = CliRunner()


def test_action_yml_structure_and_security() -> None:
    """Verify action.yml contains valid metadata, branding, inputs, and protects API keys."""
    action_path = Path("action.yml")
    assert action_path.exists(), "action.yml must exist at repository root"

    content = action_path.read_text(encoding="utf-8")

    # Branding metadata
    assert "branding:" in content
    assert "icon: 'shield'" in content or 'icon: "shield"' in content or "icon: shield" in content
    assert "color:" in content

    # Inputs presence
    for expected_input in [
        "path:",
        "fail-on:",
        "baseline:",
        "ai:",
        "model:",
        "base-url:",
        "api-key:",
        "sarif:",
        "changed-only:",
        "include-vendor:",
    ]:
        assert expected_input in content, f"Missing input {expected_input} in action.yml"

    # Security check: api-key MUST NOT be passed on CLI command line args
    assert "CRY_LLM_API_KEY: ${{ inputs.api-key }}" in content
    assert '"$INPUT_API_KEY"' not in content
    assert '"${{ inputs.api-key }}"' not in content.split("CMD=")[-1]


def test_pre_commit_hooks_yaml_structure() -> None:
    """.pre-commit-hooks.yaml must define offline scanning on staged files blocking on blockers."""
    hook_path = Path(".pre-commit-hooks.yaml")
    assert hook_path.exists(), ".pre-commit-hooks.yaml must exist at repository root"

    content = hook_path.read_text(encoding="utf-8")
    assert "id: cry" in content
    assert "entry: cry scan --no-ai --ci --fail-on blocker" in content
    assert "language: python" in content
    assert "pass_filenames: true" in content


def test_multi_file_scan_cli(tmp_path: Path) -> None:
    """Test CLI scanning multiple staged files as passed by pre-commit."""
    file1 = tmp_path / "clean.py"
    file2 = tmp_path / "also_clean.py"
    file1.write_text("x = 10\n", encoding="utf-8")
    file2.write_text("y = 20\n", encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "scan",
            str(file1),
            str(file2),
            "--no-ai",
            "--ci",
            "--fail-on",
            "blocker",
        ],
    )
    assert result.exit_code == 0
    assert "Files scanned:          2" in result.output
    assert "SAFE TO SHIP" in result.output


def test_workflows_pin_shas_and_least_privilege_permissions() -> None:
    """Every workflow under .github/workflows must declare least-privilege permissions and SHA-pin all actions."""
    import re

    workflows = sorted(Path(".github/workflows").glob("*.yml"))
    assert len(workflows) >= 2

    sha_uses_re = re.compile(
        r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@([0-9a-f]{40})\b"
    )
    any_uses_re = re.compile(r"uses:\s*(\S+)")

    for wf in workflows:
        text = wf.read_text(encoding="utf-8")
        assert "permissions:" in text, f"{wf.name} must declare explicit permissions"
        assert "contents: read" in text, f"{wf.name} must declare contents: read"
        assert "write-all" not in text, f"{wf.name} must never use write-all"

        uses_lines = [line.strip() for line in text.splitlines() if "uses:" in line]
        assert uses_lines, f"{wf.name} should contain action steps"
        for line in uses_lines:
            assert any_uses_re.search(line), f"Unexpected uses line in {wf.name}: {line}"
            assert sha_uses_re.search(line), (
                f"Unpinned action reference in {wf.name} (expected 40-char commit SHA): {line}"
            )


def test_build_binaries_workflow_pins_deps_pyinstaller_and_checksums() -> None:
    """build-binaries.yml must pin PyInstaller, install pinned deps, and upload SHA-256 checksums."""
    req_path = Path("requirements-build.txt")
    assert req_path.is_file(), "requirements-build.txt lockfile must exist at repository root"

    req_lines = [
        line.strip()
        for line in req_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert req_lines, "requirements-build.txt must list pinned packages"
    for line in req_lines:
        pkg_part = line.split(";", 1)[0].strip()
        assert "==" in pkg_part, f"Unpinned entry in requirements-build.txt: {line}"

    joined_reqs = "\n".join(req_lines).lower()
    for core_pkg in ("pydantic==", "typer==", "rich==", "httpx==", "python-dotenv=="):
        assert core_pkg in joined_reqs, f"Missing {core_pkg} in requirements-build.txt"

    wf_text = Path(".github/workflows/build-binaries.yml").read_text(encoding="utf-8")
    assert "permissions:\n  contents: read" in wf_text
    assert "contents: write" not in wf_text
    assert "pyinstaller==6.22.3" in wf_text
    assert "pip install pyinstaller\n" not in wf_text
    assert "pip install .\n" not in wf_text
    assert "-r requirements-build.txt" in wf_text
    assert "--no-deps ." in wf_text
    assert "${{ matrix.artifact_name }}.sha256" in wf_text
    assert "dist/${{ matrix.artifact_name }}.sha256" in wf_text
