"""Pattern-based defensive detectors for sensitive data and secrets.

All detectors are designed to prevent accidental disclosure of sensitive
information (OWASP LLM02) before text is sent to an AI assistant.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable, List, Optional, Pattern, Set


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    category: str
    label: str
    severity: str  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    weight: int
    owasp_ref: str
    placeholder: str
    pattern: Pattern[str]
    validator: Optional[Callable[[str], bool]] = None


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    label: str
    severity: str
    weight: int
    owasp_ref: str
    placeholder: str
    start: int
    end: int
    matched_text: str

    @property
    def masked_preview(self) -> str:
        """Return a safe, heavily masked preview suitable for audit logs."""
        text = self.matched_text
        if len(text) <= 4:
            return "*" * len(text)
        if "@" in text:
            local, domain = text.split("@", 1)
            local_mask = (local[0] + "***") if local else "***"
            return f"{local_mask}@{domain}"
        return f"{text[:2]}{'*' * max(4, len(text) - 4)}{text[-2:]}"


def _luhn_check(raw: str) -> bool:
    """Validate payment card numbers using the Luhn checksum."""
    digits = [int(ch) for ch in raw if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _uae_iban_check(raw: str) -> bool:
    """Basic structural check for UAE IBAN (AE + 21 digits, 23 chars total)."""
    compact = re.sub(r"[\s-]", "", raw).upper()
    return len(compact) == 23 and compact.startswith("AE") and compact[2:].isdigit()


RULES: List[DetectionRule] = [
    DetectionRule(
        rule_id="PII-UAE-001",
        category="UAE Identity",
        label="Emirates ID",
        severity="CRITICAL",
        weight=40,
        owasp_ref="OWASP LLM02",
        placeholder="[REDACTED_EMIRATES_ID]",
        pattern=re.compile(r"\b784[-\s]?\d{4}[-\s]?\d{7}[-\s]?\d\b"),
    ),
    DetectionRule(
        rule_id="FIN-001",
        category="Financial",
        label="Payment Card Number",
        severity="CRITICAL",
        weight=40,
        owasp_ref="OWASP LLM02",
        placeholder="[REDACTED_CARD]",
        pattern=re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        validator=_luhn_check,
    ),
    DetectionRule(
        rule_id="FIN-UAE-002",
        category="Financial",
        label="UAE IBAN",
        severity="HIGH",
        weight=25,
        owasp_ref="OWASP LLM02",
        placeholder="[REDACTED_IBAN]",
        pattern=re.compile(r"\bAE\d{2}(?:[\s-]?\d){19}\b", re.IGNORECASE),
        validator=_uae_iban_check,
    ),
    DetectionRule(
        rule_id="SEC-001",
        category="Credentials & Secrets",
        label="API Key / Secret Assignment",
        severity="CRITICAL",
        weight=40,
        owasp_ref="OWASP LLM02",
        placeholder="[REDACTED_SECRET]",
        pattern=re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd)\b\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.]{8,})['\"]?"
        ),
    ),
    DetectionRule(
        rule_id="SEC-002",
        category="Credentials & Secrets",
        label="Bearer / Token String",
        severity="CRITICAL",
        weight=35,
        owasp_ref="OWASP LLM02",
        placeholder="[REDACTED_TOKEN]",
        pattern=re.compile(r"\b(?:Bearer\s+[A-Za-z0-9\-._~+/]+=*|sk-[A-Za-z0-9\-_]{16,})\b"),
    ),
    DetectionRule(
        rule_id="SEC-003",
        category="Credentials & Secrets",
        label="Private Key Header",
        severity="CRITICAL",
        weight=45,
        owasp_ref="OWASP LLM02",
        placeholder="[REDACTED_PRIVATE_KEY]",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ),
    DetectionRule(
        rule_id="PII-001",
        category="Personal Data",
        label="Email Address",
        severity="MEDIUM",
        weight=12,
        owasp_ref="OWASP LLM02",
        placeholder="[REDACTED_EMAIL]",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    DetectionRule(
        rule_id="PII-UAE-002",
        category="Personal Data",
        label="UAE Phone Number",
        severity="MEDIUM",
        weight=15,
        owasp_ref="OWASP LLM02",
        placeholder="[REDACTED_PHONE]",
        pattern=re.compile(r"(?:\+971|00971)[-\s]?(?:5[024568]|[234679])[-\s]?\d{3}[-\s]?\d{4}\b|\b05[024568][-\s]?\d{3}[-\s]?\d{4}\b"),
    ),
    DetectionRule(
        rule_id="PII-002",
        category="Personal Data",
        label="Passport Reference",
        severity="HIGH",
        weight=25,
        owasp_ref="OWASP LLM02",
        placeholder="[REDACTED_PASSPORT]",
        pattern=re.compile(r"(?i)\bpassport(?:\s*(?:no|num|number|#))?\s*[:#-]?\s*[A-Z]{1,2}\d{6,8}\b"),
    ),
    DetectionRule(
        rule_id="NET-001",
        category="Network",
        label="Internal IPv4 Address",
        severity="LOW",
        weight=8,
        owasp_ref="OWASP LLM02",
        placeholder="[REDACTED_INTERNAL_IP]",
        pattern=re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
        ),
    ),
    DetectionRule(
        rule_id="GOV-001",
        category="Data Classification",
        label="Restricted / Confidential Marking",
        severity="MEDIUM",
        weight=15,
        owasp_ref="NIST AI RMF",
        placeholder="[CLASSIFICATION_FLAG]",
        pattern=re.compile(r"(?i)\b(?:STRICTLY CONFIDENTIAL|INTERNAL USE ONLY|DO NOT SHARE EXTERNALLY|RESTRICTED)\b"),
    ),
]


def scan_text(text: str, enabled_rule_ids: Optional[Iterable[str]] = None) -> List[Finding]:
    """Scan text and return non-overlapping findings sorted by start offset."""
    allowed: Optional[Set[str]] = set(enabled_rule_ids) if enabled_rule_ids is not None else None
    raw_findings: List[Finding] = []

    for rule in RULES:
        if allowed is not None and rule.rule_id not in allowed:
            continue
        for match in rule.pattern.finditer(text):
            value = match.group(0)
            if rule.validator and not rule.validator(value):
                continue
            raw_findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    label=rule.label,
                    severity=rule.severity,
                    weight=rule.weight,
                    owasp_ref=rule.owasp_ref,
                    placeholder=rule.placeholder,
                    start=match.start(),
                    end=match.end(),
                    matched_text=value,
                )
            )

    # Prefer earlier start; on overlap, prefer higher weight then longer match.
    raw_findings.sort(key=lambda f: (f.start, -f.weight, -(f.end - f.start)))
    resolved: List[Finding] = []
    last_end = -1
    for finding in raw_findings:
        if finding.start >= last_end:
            resolved.append(finding)
            last_end = finding.end
    return resolved
