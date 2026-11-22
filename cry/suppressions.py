"""Inline suppression engine for CRY.

Allows developers to mark intentional exceptions or false positives using:
`// cry-ignore: <rule-id> reason: <text>`
on the same line or the preceding line.

A reason is strictly REQUIRED; without one, the suppression does not apply
and a visible console warning is emitted.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from rich.console import Console

if TYPE_CHECKING:
    from cry.models import Finding

# Matches: cry-ignore: <rule-id> [reason: <text>]
# Captures: group(1) = rule_id, group(2) = reason (optional)
INLINE_IGNORE_REGEX = re.compile(
    r"""cry-ignore:\s*([a-zA-Z0-9_\-\*]+)(?:\s+reason:\s*([^\r\n]+))?""",
    re.IGNORECASE,
)


def _clean_suppression_reason(reason_raw: str | None) -> str | None:
    """Clean suppression reason, stripping comment closures like */ or -->."""
    if not reason_raw:
        return None
    r = reason_raw.strip()
    # Remove trailing comment delimiters
    if r.endswith("*/"):
        r = r[:-2].strip()
    if r.endswith("-->"):
        r = r[:-3].strip()
    return r if r else None


def check_inline_directive(
    line_text: str,
    finding_rule_id: str,
) -> tuple[bool, str | None, bool, str | None]:
    """Check a single line of text for a cry-ignore directive.

    Returns:
        tuple of (is_suppressed, reason, missing_reason_error, specified_rule_id)
    """
    match = INLINE_IGNORE_REGEX.search(line_text)
    if not match:
        return False, None, False, None

    specified_rule = match.group(1).strip()
    reason_raw = match.group(2)
    cleaned_reason = _clean_suppression_reason(reason_raw)

    # Check rule match
    rule_matches = specified_rule == "*" or specified_rule.lower() == finding_rule_id.lower()

    if not rule_matches:
        return False, None, False, specified_rule

    # Reason is strictly required!
    if not cleaned_reason:
        return False, None, True, specified_rule

    return True, cleaned_reason, False, specified_rule


def apply_inline_suppressions(
    findings: Sequence[Finding],
    base_dir: Path,
    console: Console | None = None,
) -> list[str]:
    """Scan source files for inline `cry-ignore` directives on the same or preceding line.

    If a suppression is missing a reason, it will not apply and a visible warning is printed.
    Returns a list of warning messages emitted.
    """
    c = console or Console()
    warnings: list[str] = []

    # Cache file contents to avoid re-reading files with multiple findings
    file_cache: dict[str, list[str]] = {}

    for f in findings:
        if not f.file_path or not f.line_start:
            continue

        raw_path = Path(f.file_path)
        full_path = (base_dir / raw_path) if not raw_path.is_absolute() else raw_path

        if not full_path.is_file():
            continue

        cache_key = str(full_path.resolve())
        if cache_key not in file_cache:
            try:
                file_cache[cache_key] = full_path.read_text(
                    encoding="utf-8", errors="ignore"
                ).splitlines()
            except OSError:
                continue

        lines = file_cache[cache_key]
        line_idx = f.line_start - 1  # 0-indexed line number

        if line_idx < 0 or line_idx >= len(lines):
            continue

        # Check line candidates: preceding line (if any) then current line
        candidates = []
        if line_idx > 0:
            candidates.append((line_idx - 1, lines[line_idx - 1]))
        candidates.append((line_idx, lines[line_idx]))

        for candidate_idx, line_text in candidates:
            if "cry-ignore" not in line_text.lower():
                continue

            is_suppressed, reason, missing_reason, spec_rule = check_inline_directive(
                line_text, f.rule_id
            )

            if missing_reason:
                warn_msg = (
                    f"Invalid suppression in {f.file_path}:{candidate_idx + 1} for '{f.rule_id}': "
                    f"a reason is REQUIRED ('cry-ignore: <rule-id> reason: <text>'). Suppression ignored."
                )
                warnings.append(warn_msg)
                c.print(f"  [bold yellow]⚠ Warning:[/bold yellow] [yellow]{warn_msg}[/yellow]")
            elif is_suppressed and reason:
                f.is_suppressed = True
                f.suppression_reason = reason
                f.suppression_type = "inline"
                break

    return warnings
