"""Redaction engine and risk scoring for scanned AI prompts/outputs."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional

from .detectors import Finding, scan_text


@dataclass
class RedactionResult:
    original_text: str
    redacted_text: str
    findings: List[Finding]
    risk_score: int
    risk_level: str

    @property
    def is_clean(self) -> bool:
        return len(self.findings) == 0

    def counts_by_severity(self) -> Dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts


def calculate_risk_level(score: int) -> str:
    """Map a 0-100 risk score to a human-readable severity level."""
    if score == 0:
        return "CLEAN"
    if score < 25:
        return "LOW"
    if score < 50:
        return "MEDIUM"
    if score < 75:
        return "HIGH"
    return "CRITICAL"


def redact_text(
    text: str,
    mode: str = "placeholder",
    enabled_rule_ids: Optional[Iterable[str]] = None,
) -> RedactionResult:
    """Scan and redact sensitive data from text.

    Args:
        text: Input prompt or model response.
        mode: "placeholder" replaces matches with typed tags like
              [REDACTED_EMIRATES_ID]; "mask" replaces them with masked previews.
        enabled_rule_ids: Optional subset of rule IDs to evaluate.
    """
    if mode not in {"placeholder", "mask"}:
        raise ValueError(f"Unsupported redaction mode: {mode!r}. Use 'placeholder' or 'mask'.")

    findings = scan_text(text, enabled_rule_ids=enabled_rule_ids)
    if not findings:
        return RedactionResult(
            original_text=text,
            redacted_text=text,
            findings=[],
            risk_score=0,
            risk_level="CLEAN",
        )

    parts: List[str] = []
    cursor = 0
    for finding in findings:
        parts.append(text[cursor : finding.start])
        replacement = finding.placeholder if mode == "placeholder" else finding.masked_preview
        parts.append(replacement)
        cursor = finding.end
    parts.append(text[cursor:])

    risk_score = min(100, sum(f.weight for f in findings))
    return RedactionResult(
        original_text=text,
        redacted_text="".join(parts),
        findings=findings,
        risk_score=risk_score,
        risk_level=calculate_risk_level(risk_score),
    )
