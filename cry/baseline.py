"""Baseline snapshot engine for CRY.

Allows teams to baseline existing vulnerabilities into `.cry-baseline.json` so
subsequent scans only fail or report newly introduced issues.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import BaseModel, Field
from rich.console import Console

from cry import __version__
from cry.fingerprints import assign_fingerprints

if TYPE_CHECKING:
    from cry.models import Finding


class BaselineEntry(BaseModel):
    """An individual finding recorded in the baseline snapshot."""

    fingerprint: str = Field(description="Deterministic SHA-256 fingerprint")
    rule_id: str = Field(description="Rule identifier")
    file_path: str = Field(description="Normalized project-relative file path")
    line_start: int | None = Field(default=None, description="Starting line number when baselined")
    title: str | None = Field(default=None, description="Title of the finding")
    code_snippet: str | None = Field(default=None, description="Normalized code snippet")


class BaselineData(BaseModel):
    """Schema for `.cry-baseline.json` files."""

    cry_version: str = Field(description="CRY version that generated the baseline")
    created_at: str = Field(description="ISO 8601 timestamp of creation")
    target: str = Field(description="Scanned target path")
    total_findings: int = Field(description="Total number of baselined findings")
    fingerprints: list[str] = Field(
        default_factory=list, description="Flat list of SHA-256 fingerprints for fast lookup"
    )
    findings: list[BaselineEntry] = Field(
        default_factory=list, description="Detailed baseline records"
    )


def create_baseline(
    findings: Sequence[Finding],
    target_path: Path,
    output_file: Path | None = None,
) -> Path:
    """Serialize all detected findings into a `.cry-baseline.json` snapshot file."""
    # Ensure fingerprints and occurrences are assigned
    assign_fingerprints(findings, base_dir=target_path)

    dest = output_file or (target_path / ".cry-baseline.json")
    dest.parent.mkdir(parents=True, exist_ok=True)

    entries: list[BaselineEntry] = []
    fps: list[str] = []

    for f in findings:
        entries.append(
            BaselineEntry(
                fingerprint=f.fingerprint,
                rule_id=f.rule_id,
                file_path=f.file_path or "",
                line_start=f.line_start,
                title=f.title,
                code_snippet=f.code_snippet,
            )
        )
        fps.append(f.fingerprint)

    data = BaselineData(
        cry_version=__version__,
        created_at=datetime.now(UTC).isoformat(),
        target=str(target_path),
        total_findings=len(entries),
        fingerprints=sorted(set(fps)),
        findings=entries,
    )

    dest.write_text(data.model_dump_json(indent=2), encoding="utf-8")
    return dest


def load_baseline(baseline_path: Path) -> tuple[BaselineData | None, set[str]]:
    """Load baseline snapshot and extract set of fingerprints.

    Returns:
        (BaselineData, set of fingerprints) or (None, empty set) if missing/invalid.
    """
    if not baseline_path.is_file():
        return None, set()

    try:
        raw = json.loads(baseline_path.read_text(encoding="utf-8"))
        data = BaselineData.model_validate(raw)
        fps = set(data.fingerprints)
        if not fps and data.findings:
            fps = {item.fingerprint for item in data.findings}
        return data, fps
    except Exception:
        return None, set()


def filter_baseline_findings(
    findings: Sequence[Finding],
    baseline_path: Path,
    console: Console | None = None,
) -> tuple[list[Finding], list[Finding], int, int]:
    """Filter findings against a baseline snapshot.

    Returns:
        tuple of (active_findings, baselined_findings, baselined_count, stale_count)
    """
    c = console or Console()
    baseline_data, baseline_fps = load_baseline(baseline_path)
    if not baseline_data or not baseline_fps:
        c.print(
            f"[bold yellow]Warning: Baseline file '{baseline_path}' is empty or invalid.[/bold yellow]"
        )
        return list(findings), [], 0, 0

    active: list[Finding] = []
    baselined: list[Finding] = []
    seen_fps: set[str] = set()

    for f in findings:
        if f.fingerprint in baseline_fps:
            f.is_baselined = True
            f.suppression_reason = f"Baselined in {baseline_path.name}"
            f.suppression_type = "baseline"
            baselined.append(f)
            seen_fps.add(f.fingerprint)
        else:
            active.append(f)

    # Check for stale baseline entries (fingerprints in baseline that no longer exist in code)
    stale_fps = baseline_fps - seen_fps
    stale_count = len(stale_fps)
    if stale_count > 0:
        c.print(
            f"  [bold yellow]⚠ Warning:[/bold yellow] [yellow]{stale_count} stale baseline entry(ies) in {baseline_path.name} "
            f"(issues resolved or removed from codebase). Run 'cry baseline create' to refresh.[/yellow]"
        )

    return active, baselined, len(baselined), stale_count


def prune_baseline(
    findings: Sequence[Finding],
    target_path: Path,
    baseline_path: Path,
) -> tuple[Path, int, int]:
    """Remove stale entries from an existing baseline snapshot without adding new findings.

    Returns:
        tuple of (baseline_path, pruned_count, retained_count)

    Raises:
        FileNotFoundError: When `baseline_path` does not exist.
        ValueError: When `baseline_path` cannot be parsed as valid BaselineData.
    """
    if not baseline_path.is_file():
        raise FileNotFoundError(f"Baseline file not found: {baseline_path}")

    try:
        raw = json.loads(baseline_path.read_text(encoding="utf-8"))
        existing = BaselineData.model_validate(raw)
    except Exception as e:
        raise ValueError(f"Invalid baseline JSON '{baseline_path}': {e}") from e

    assign_fingerprints(findings, base_dir=target_path)
    current_fps = {f.fingerprint for f in findings}

    existing_fps = set(existing.fingerprints) | {e.fingerprint for e in existing.findings}
    retained_entries = [e for e in existing.findings if e.fingerprint in current_fps]
    retained_fps = sorted({e.fingerprint for e in retained_entries} | (existing_fps & current_fps))
    pruned_count = len(existing_fps - set(retained_fps))

    updated = BaselineData(
        cry_version=__version__,
        created_at=datetime.now(UTC).isoformat(),
        target=str(target_path),
        total_findings=len(retained_fps),
        fingerprints=retained_fps,
        findings=retained_entries,
    )
    baseline_path.write_text(updated.model_dump_json(indent=2), encoding="utf-8")
    return baseline_path, pruned_count, len(retained_fps)
