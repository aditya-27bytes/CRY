"""Tests for GitHub Action (action.yml) and pre-commit hook (.pre-commit-hooks.yaml)."""

from __future__ import annotations

import re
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


def _find_malformed_hashes(text: str, source_name: str) -> list[str]:
    """Return error messages for any malformed SHA-1 (40-hex) or SHA-256 (64-hex) tokens."""
    errors: list[str] = []

    uses_ref_re = re.compile(r"uses:\s*[^\s#]+@([^\s#]+)")
    for lineno, line in enumerate(text.splitlines(), start=1):
        m_uses = uses_ref_re.search(line)
        if m_uses:
            ref = m_uses.group(1)
            if not re.fullmatch(r"[0-9a-f]{40}", ref):
                errors.append(
                    f"{source_name}:{lineno}: action ref {ref!r} must be a 40-char lowercase commit SHA"
                )

    sha256_claim_re = re.compile(r"(?:sha256|sha-256)\s*[:=]\s*([0-9a-fA-F]+)\b", re.IGNORECASE)
    for lineno, line in enumerate(text.splitlines(), start=1):
        for m_sha in sha256_claim_re.finditer(line):
            digest = m_sha.group(1)
            if len(digest) != 64:
                errors.append(
                    f"{source_name}:{lineno}: sha256 digest {digest!r} has length {len(digest)} (expected 64)"
                )

    hex_candidate_re = re.compile(r"\b[0-9a-fA-F]{32,80}\b")
    for lineno, line in enumerate(text.splitlines(), start=1):
        for m_hex in hex_candidate_re.finditer(line):
            tok = m_hex.group(0)
            if len(tok) not in (40, 64):
                errors.append(
                    f"{source_name}:{lineno}: hex digest candidate {tok!r} has invalid length {len(tok)} (expected 40 or 64)"
                )

    return errors


def test_workflows_and_requirements_have_valid_hash_lengths() -> None:
    """Every workflow and requirements file must only contain well-formed 40-hex or 64-hex digests."""
    wf_files = [
        p
        for ext in ("*.yml", "*.yaml")
        for p in sorted(Path(".github/workflows").glob(ext))
        if p.is_file()
    ]
    req_files = [
        p
        for p in sorted(Path(".").rglob("*requirements*.txt"))
        if p.is_file()
        and not any(
            part in {".git", ".venv", "venv", "node_modules", "eval_runs", "files"}
            for part in p.parts
        )
    ]
    targets = wf_files + req_files
    assert targets, "Expected workflow and requirements files in repository"

    all_errors: list[str] = []
    for path in targets:
        all_errors.extend(_find_malformed_hashes(path.read_text(encoding="utf-8"), str(path)))
    assert all_errors == [], f"Malformed hash literals detected: {all_errors}"

    # Verify the validator catches malformed 39-hex and 63-hex strings as regression protection
    bad_sample = (
        "uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af68\n"
        "# sdist sha256: 05eb2f5615503e72939a17d0a4b4aff572c6b0438ee4a17d0a4b481f399362d\n"
    )
    caught = _find_malformed_hashes(bad_sample, "synthetic.yml")
    assert len(caught) >= 2
