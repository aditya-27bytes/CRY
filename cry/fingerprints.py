"""Stable, deterministic finding fingerprints for CRY.

Computes unique SHA-256 fingerprints based on:
1. Rule ID (e.g. CRY-SQL-001, secret-github-pat)
2. Project-relative path with normalized separators ('/')
3. Whitespace-normalized form of the flagged code snippet (not line numbers alone)
4. Occurrence ordinal to deterministically disambiguate duplicate identical lines in the same file.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from cry.models import Finding


def normalize_relative_path(path_str: str | None, base_dir: Path | str | None = None) -> str:
    """Normalize a file path to a clean, project-relative string with forward slashes.

    Handles Windows vs. Linux separators, leading './' or '/', redundant slashes,
    and converts absolute paths to relative if base_dir is supplied.
    """
    if not path_str:
        return ""

    # Replace backslashes with forward slashes
    clean = path_str.replace("\\", "/").strip()

    # If base_dir provided, make relative to base_dir
    if base_dir:
        base_clean = str(base_dir).replace("\\", "/").rstrip("/")
        if clean.startswith(base_clean + "/"):
            clean = clean[len(base_clean) + 1 :]
        elif clean == base_clean:
            clean = ""

    # Strip Windows drive letters if still present (e.g., C:/...)
    clean = re.sub(r"^[a-zA-Z]:[/]?", "", clean)

    # Strip leading './' and leading slashes
    while clean.startswith("./"):
        clean = clean[2:]
    clean = clean.lstrip("/")

    # Collapse redundant slashes
    clean = re.sub(r"/+", "/", clean)

    return clean


def normalize_code_snippet(code: str | None) -> str:
    """Normalize code snippet by collapsing all whitespace sequences into a single space.

    Ensures fingerprints survive line shifts, indentation changes, and CRLF vs LF.
    """
    if not code:
        return ""
    # Collapse all whitespace characters (\s = space, tab, newline, carriage return) to a single space
    return re.sub(r"\s+", " ", code).strip()


def compute_finding_fingerprint(
    rule_id: str | None,
    file_path: str | None,
    code_snippet: str | None,
    occurrence: int = 0,
    base_dir: Path | str | None = None,
) -> str:
    """Compute a deterministic 64-character SHA-256 fingerprint for a finding.

    Inputs:
      - rule_id: rule identifier (normalized)
      - file_path: normalized project-relative file path with forward slashes
      - code_snippet: whitespace-normalized offending code snippet
      - occurrence: 0-based ordinal index for disambiguating identical duplicates in the same file
    """
    norm_rule = (rule_id or "").strip()
    norm_path = normalize_relative_path(file_path, base_dir=base_dir)
    norm_code = normalize_code_snippet(code_snippet)

    # Use JSON array representation for canonical unambiguous serialization
    canonical = json.dumps(
        [norm_rule, norm_path, norm_code, occurrence],
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def assign_fingerprints(
    findings: Sequence[Finding],
    base_dir: Path | str | None = None,
) -> list[Finding]:
    """Assign deterministic occurrence indices and fingerprints across a sequence of findings.

    Duplicate findings in the same file with identical rule_id and normalized code
    are disambiguated deterministically by their order of appearance (line_start, line_end).
    """
    # Group findings by (normalized_path, rule_id, normalized_code)
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    for f in findings:
        # Ensure rule_id is populated
        if not f.rule_id:
            f.rule_id = f.cwe_id or f.title or f.tool or "UNKNOWN"

        norm_path = normalize_relative_path(f.file_path, base_dir=base_dir)
        norm_code = normalize_code_snippet(f.code_snippet)
        key = (norm_path, f.rule_id, norm_code)
        groups.setdefault(key, []).append(f)

    # For each group, sort deterministically by line number and assign ordinal occurrence
    for group in groups.values():
        group.sort(key=lambda item: (item.line_start or 0, item.line_end or 0, item.id))
        for idx, item in enumerate(group):
            item.occurrence = idx
            item.fingerprint = compute_finding_fingerprint(
                rule_id=item.rule_id,
                file_path=item.file_path,
                code_snippet=item.code_snippet,
                occurrence=idx,
                base_dir=base_dir,
            )

    return list(findings)
