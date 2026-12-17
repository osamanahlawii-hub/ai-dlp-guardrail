"""Privacy-safe JSON audit logging and Markdown compliance reporting.

Important: Raw sensitive values are NEVER written to audit logs or reports.
Only rule metadata, counts, and heavily masked previews are recorded.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from .redactor import RedactionResult


def build_audit_entry(result: RedactionResult, source: str, mode: str) -> Dict[str, Any]:
    """Build a single privacy-safe audit record."""
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": source,
        "redaction_mode": mode,
        "risk_score": result.risk_score,
        "risk_level": result.risk_level,
        "total_findings": len(result.findings),
        "severity_counts": result.counts_by_severity(),
        "action": "ALLOWED" if result.is_clean else "REDACTED",
        "findings": [
            {
                "rule_id": f.rule_id,
                "category": f.category,
                "label": f.label,
                "severity": f.severity,
                "owasp_ref": f.owasp_ref,
                "masked_preview": f.masked_preview,
            }
            for f in result.findings
        ],
    }


def append_audit_log(
    result: RedactionResult,
    log_path: str | Path = "audit_log.json",
    source: str = "stdin",
    mode: str = "placeholder",
) -> Dict[str, Any]:
    """Append a privacy-safe audit entry to a JSON log file."""
    path = Path(log_path)
    entries: List[Dict[str, Any]] = []
    if path.exists():
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(existing, list):
                entries = existing
        except json.JSONDecodeError:
            entries = []

    entry = build_audit_entry(result, source=source, mode=mode)
    entries.append(entry)
    path.write_text(json.dumps(entries, indent=2), encoding="utf-8")
    return entry


def export_markdown_report(
    result: RedactionResult,
    report_path: str | Path,
    source: str = "stdin",
    mode: str = "placeholder",
) -> Path:
    """Export a clean, privacy-safe Markdown summary report."""
    path = Path(report_path)
    counts = result.counts_by_severity()
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    lines = [
        "# AI DLP Guardrail — Scan Report",
        "",
        f"- **Timestamp:** {timestamp}",
        f"- **Source:** `{source}`",
        f"- **Action:** `{'ALLOWED' if result.is_clean else 'REDACTED'}`",
        f"- **Redaction Mode:** `{mode}`",
        f"- **Risk Score:** `{result.risk_score}/100` (**{result.risk_level}**)",
        f"- **Total Findings:** `{len(result.findings)}` "
        f"(Critical: {counts['CRITICAL']}, High: {counts['HIGH']}, "
        f"Medium: {counts['MEDIUM']}, Low: {counts['LOW']})",
        "",
        "> **Privacy note:** Raw sensitive values are never stored in this report.",
        "",
    ]

    if result.is_clean:
        lines.append("No sensitive data or restricted markings were detected.")
    else:
        lines.extend(
            [
                "## Findings Summary",
                "",
                "| Rule ID | Category | Finding | Severity | Reference | Masked Preview |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in result.findings:
            safe_preview = f.masked_preview.replace("|", "\\|")
            lines.append(
                f"| `{f.rule_id}` | {f.category} | {f.label} | **{f.severity}** | {f.owasp_ref} | `{safe_preview}` |"
            )

        lines.extend(
            [
                "",
                "## Safe Redacted Text",
                "",
                "```text",
                result.redacted_text,
                "```",
            ]
        )

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path
