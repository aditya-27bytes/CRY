"""SARIF 2.1.0 reporter for CRY security findings.

Conforms to OASIS SARIF v2.1.0 specification for GitHub Code Scanning and IDE integration:
- Maps CRY severities to SARIF levels (error, warning, note).
- Includes rule definitions with help, markdown documentation, and CWE tags when present.
- Records CRY deterministic fingerprint under `partialFingerprints["cry/v1"]` and omits
  `primaryLocationLineHash` so `github/codeql-action/upload-sarif` can compute GitHub's native
  line hash from checked-out source files.
  Ref: https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning#providing-data-to-track-code-scanning-alerts-across-runs
- Redacts/masks raw secret values in code snippets.
- Preserves inline and baseline suppressions in SARIF results.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from cry import __version__
from cry.fingerprints import normalize_relative_path
from cry.models import Severity, TriagedFinding, VerdictReport

# Standard SARIF 2.1.0 schema URI recognized by GitHub Code Scanning & IDE viewers
# Official OASIS Errata 01 schema:
# https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"


def severity_to_sarif_level(severity: Severity | str) -> str:
    """Map CRY severity to standard SARIF 2.1.0 result level."""
    s = str(severity).upper()
    if s in (Severity.CRITICAL.value, Severity.HIGH.value, "CRITICAL", "HIGH"):
        return "error"
    if s in (Severity.MEDIUM.value, "MEDIUM"):
        return "warning"
    if s in (Severity.LOW.value, Severity.INFO.value, "LOW", "INFO"):
        return "note"
    return "warning"


def _mask_snippet_secrets(snippet: str | None, max_len: int = 200) -> str:
    """Safely redact any potential raw credentials and cap snippet length for SARIF."""
    if not snippet:
        return ""
    text = snippet.strip()
    if len(text) > max_len:
        text = text[:max_len] + "..."

    # Mask known secret prefixes if unredacted
    text = re.sub(r"(sk-[A-Za-z0-9_\-]{8})[A-Za-z0-9_\-]+", r"\1****", text)
    text = re.sub(r"(ghp_[A-Za-z0-9]{6})[A-Za-z0-9]+", r"\1****", text)
    text = re.sub(r"(AKIA[A-Z0-9]{6})[A-Z0-9]+", r"\1****", text)
    text = re.sub(r"(sk_live_[A-Za-z0-9]{6})[A-Za-z0-9]+", r"\1****", text)
    return text


def generate_sarif_dict(report: VerdictReport) -> dict[str, Any]:
    """Generate a SARIF 2.1.0 dictionary structure from a VerdictReport."""
    # Collect all findings across all report tiers
    all_triaged: list[TriagedFinding] = (
        report.blockers
        + report.warnings
        + report.likely_false_positives
        + report.suppressed
        + report.baselined
    )

    # Sort deterministically
    all_triaged.sort(
        key=lambda tf: (
            tf.finding.file_path or "",
            tf.finding.line_start or 0,
            tf.finding.rule_id,
            tf.finding.fingerprint,
        )
    )

    # Build unique rules table for tool driver
    rules_dict: dict[str, dict[str, Any]] = {}
    rule_indices: dict[str, int] = {}

    for tf in all_triaged:
        f = tf.finding
        rule_id = f.rule_id or f.cwe_id or f.tool or "CRY-GENERIC"
        if rule_id not in rules_dict:
            rule_indices[rule_id] = len(rules_dict)
            level = severity_to_sarif_level(f.severity)

            # Build tags: CWE tag only when present!
            tags = ["security"]
            if f.cwe_id:
                clean_cwe = f.cwe_id.strip().lower()
                if not clean_cwe.startswith("cwe-"):
                    clean_cwe = f"cwe-{clean_cwe}"
                tags.append(f"external/cwe/{clean_cwe}")

            rule_entry: dict[str, Any] = {
                "id": rule_id,
                "name": f.title or rule_id,
                "shortDescription": {"text": f.title or rule_id},
                "fullDescription": {"text": f.description or f.title or rule_id},
                "defaultConfiguration": {"level": level},
                "help": {
                    "text": f.fix_hint or f.description or "Review and remediate finding.",
                    "markdown": (
                        f"**{f.title}**\n\n"
                        f"{f.description}\n\n"
                        f"**Recommendation**: {f.fix_hint or 'Review and validate code context.'}"
                    ),
                },
                "properties": {
                    "tags": tags,
                    "problem.severity": (
                        "error"
                        if level == "error"
                        else "warning"
                        if level == "warning"
                        else "recommendation"
                    ),
                },
            }
            rules_dict[rule_id] = rule_entry

    rules_list = list(rules_dict.values())

    # Build SARIF results
    results_list: list[dict[str, Any]] = []
    for tf in all_triaged:
        f = tf.finding
        rule_id = f.rule_id or f.cwe_id or f.tool or "CRY-GENERIC"
        rule_idx = rule_indices.get(rule_id, 0)
        level = severity_to_sarif_level(f.severity)
        norm_path = normalize_relative_path(f.file_path) or "."

        line_start = max(1, f.line_start or 1)
        line_end = max(line_start, f.line_end or line_start)
        masked_code = _mask_snippet_secrets(f.code_snippet)

        # Omit `primaryLocationLineHash`: CRY's SHA-256 fingerprint does not match
        # github/codeql-action/upload-sarif's internal 64-bit hash:occurrence format.
        # Omitting it allows upload-sarif to calculate primaryLocationLineHash from
        # checked-out source files while preserving CRY's own `cry/v1` fingerprint.
        # Ref: https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning
        result_item: dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": rule_idx,
            "level": level,
            "message": {
                "text": f.description or f.title or "Security finding detected by CRY.",
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": norm_path,
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {
                            "startLine": line_start,
                            "endLine": line_end,
                            "snippet": {
                                "text": masked_code,
                            },
                        },
                    }
                }
            ],
            "partialFingerprints": {
                "cry/v1": f.fingerprint,
            },
            "properties": {
                "confidence": round(f.confidence, 2),
                "category": f.category.value,
                "tool": f.tool,
            },
        }

        # Track suppressions in SARIF results
        if f.is_suppressed or f.is_baselined:
            result_item["suppressions"] = [
                {
                    "kind": "inSource" if f.is_suppressed else "external",
                    "justification": f.suppression_reason or "Suppressed",
                    "status": "accepted",
                }
            ]

        results_list.append(result_item)

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CRY",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": "https://github.com/aditya-27bytes/CRY",
                        "rules": rules_list,
                    }
                },
                "results": results_list,
                "properties": {
                    "fileErrors": list(report.file_errors),
                    "fileErrorsCount": report.file_errors_count or len(report.file_errors),
                },
            }
        ],
    }


def export_sarif_report(report: VerdictReport, output_path: Path) -> Path:
    """Export VerdictReport as an OASIS SARIF 2.1.0 JSON file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_data = generate_sarif_dict(report)
    json_text = json.dumps(sarif_data, indent=2)
    output_path.write_text(json_text, encoding="utf-8")
    return output_path
