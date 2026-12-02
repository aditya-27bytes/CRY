"""Static hygiene tests for Dockerfile and .dockerignore (no Docker daemon required)."""

from __future__ import annotations

import fnmatch
import re
import shlex
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCKERFILE = ROOT / "Dockerfile"
DOCKERIGNORE = ROOT / ".dockerignore"


def _parse_dockerignore(path: Path) -> list[str]:
    """Return non-empty, non-comment patterns from .dockerignore."""
    lines: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lines.append(stripped)
    return lines


def _match_dockerignore_pattern(rel_path: str, pattern: str) -> bool:
    """Match a POSIX relative path against a single .dockerignore pattern."""
    pat = pattern.lstrip("/").rstrip("/")
    rel = rel_path.lstrip("/").rstrip("/")
    if not pat or not rel:
        return False

    parts = rel.split("/")
    if pat.startswith("**/"):
        sub = pat[3:]
        return any(
            fnmatch.fnmatch("/".join(parts[i:]), sub) or fnmatch.fnmatch(parts[i], sub)
            for i in range(len(parts))
        )

    if "/" in pat:
        return fnmatch.fnmatch(rel, pat) or rel == pat or rel.startswith(f"{pat}/")

    # Single-segment pattern matches root entry or prefix directory
    return fnmatch.fnmatch(parts[0], pat) or any(fnmatch.fnmatch(seg, pat) for seg in parts)


def _is_ignored(rel_path: str, patterns: list[str]) -> bool:
    """Evaluate last-match-wins .dockerignore semantics including `!` negations."""
    ignored = False
    for raw_pat in patterns:
        negated = raw_pat.startswith("!")
        pat = raw_pat[1:].strip() if negated else raw_pat
        if _match_dockerignore_pattern(rel_path, pat):
            ignored = not negated
    return ignored


def _parse_dockerfile_instructions(path: Path) -> list[tuple[str, str]]:
    """Join continuation lines and return (INSTRUCTION, remainder) pairs."""
    instructions: list[tuple[str, str]] = []
    buf: list[str] = []

    for raw in path.read_text(encoding="utf-8").splitlines():
        stripped = raw.strip()
        if (not stripped or stripped.startswith("#")) and not buf:
            continue
        if stripped.endswith("\\"):
            buf.append(stripped[:-1].rstrip())
            continue
        buf.append(stripped)
        joined = " ".join(part for part in buf if part).strip()
        buf = []
        if not joined or joined.startswith("#"):
            continue
        tokens = joined.split(None, 1)
        instr = tokens[0].upper()
        rest = tokens[1] if len(tokens) > 1 else ""
        instructions.append((instr, rest))

    return instructions


def _extract_copy_sources(rest: str) -> list[str]:
    """Extract source path tokens from a Dockerfile COPY/ADD argument string."""
    tokens = shlex.split(rest)
    non_flag = [tok for tok in tokens if not tok.startswith("--")]
    if len(non_flag) < 2:
        return []
    return non_flag[:-1]


def test_dockerignore_excludes_sensitive_and_cache_paths() -> None:
    """Verify .dockerignore exists, excludes secrets/caches/clones, and preserves .env.example."""
    assert DOCKERIGNORE.is_file(), ".dockerignore is missing from repository root"
    patterns = _parse_dockerignore(DOCKERIGNORE)

    assert ".env" in patterns
    assert "!.env.example" in patterns

    must_ignore = [
        ".env",
        ".env.production",
        "subdir/.env.local",
        ".git",
        ".git/config",
        "__pycache__/mod.pyc",
        "cry/__pycache__/cli.cpython-311.pyc",
        ".pytest_cache/v/cache/lastfailed",
        ".mypy_cache/3.11/cry",
        ".ruff_cache/0.4.0",
        ".venv/Scripts/python.exe",
        "venv/bin/activate",
        "build/lib/cry",
        "dist/cry-0.5.2.whl",
        "report.sarif",
        ".cry-baseline.json",
        "node_modules/lodash/index.js",
        "tests/test_cli_exit_codes.py",
        "evals/cache/nodegoat/server.js",
        "targets/nodegoat/package.json",
    ]
    for sample in must_ignore:
        assert _is_ignored(sample, patterns), f".dockerignore failed to exclude {sample!r}"

    must_keep = [
        ".env.example",
        "pyproject.toml",
        "README.md",
        "LICENSE",
        "cry/cli.py",
        "cry/rules/catalog/sast.toml",
    ]
    for sample in must_keep:
        assert not _is_ignored(sample, patterns), f".dockerignore unexpectedly excluded {sample!r}"


def test_dockerfile_non_root_user_workdir_and_safe_copies() -> None:
    """Verify Dockerfile sets non-root USER, keeps WORKDIR /workspace, and copies no ignored paths."""
    assert DOCKERFILE.is_file()
    patterns = _parse_dockerignore(DOCKERIGNORE)
    instructions = _parse_dockerfile_instructions(DOCKERFILE)

    user_directives = [rest.strip() for instr, rest in instructions if instr == "USER"]
    assert user_directives, "Dockerfile must specify a USER directive"
    final_user = user_directives[-1]
    user_part = final_user.split(":")[0].strip()
    assert user_part not in ("", "root", "0"), (
        f"Dockerfile final USER must be non-root, got {final_user!r}"
    )

    workdirs = [rest.strip() for instr, rest in instructions if instr == "WORKDIR"]
    assert workdirs and workdirs[-1] == "/workspace", "Dockerfile final WORKDIR must be /workspace"

    copy_instructions = [rest for instr, rest in instructions if instr in ("COPY", "ADD")]
    assert copy_instructions, "Dockerfile must contain at least one COPY instruction"
    for rest in copy_instructions:
        sources = _extract_copy_sources(rest)
        assert sources, f"COPY/ADD instruction has no sources: {rest!r}"
        for src in sources:
            normalized = src.strip("./") or "."
            assert normalized != ".", "Dockerfile must copy explicit safe inputs rather than '.'"
            assert not _is_ignored(normalized, patterns), (
                f"Dockerfile copies path {src!r} which is excluded by .dockerignore"
            )


def test_dockerfile_pins_base_image_to_sha256_digest() -> None:
    """Verify Dockerfile FROM instruction pins an immutable 64-hex sha256 manifest digest."""
    instructions = _parse_dockerfile_instructions(DOCKERFILE)
    from_directives = [rest.strip() for instr, rest in instructions if instr == "FROM"]
    assert from_directives, "Dockerfile must contain a FROM instruction"
    for base_ref in from_directives:
        assert re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", base_ref), (
            f"Dockerfile base image must pin @sha256:<64-hex>, got {base_ref!r}"
        )
