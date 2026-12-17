# AI DLP Guardrail (UAE-Ready)

A lightweight, **strictly defensive** Data Loss Prevention (DLP) guardrail that detects and redacts sensitive personal data, UAE identifiers, credentials, and classification markings **before** text is sent to an AI assistant.

Includes both a **zero-dependency Python CLI** and a **100% client-side interactive web demo** (`web/index.html`).

---

## Why I Built This
As organizations adopt AI tools, accidental pasting of confidential data (employee IDs, bank details, passports, API keys, and internal notes) is one of the most common real-world risks — mapped to **OWASP LLM02 (Sensitive Information Disclosure)** and **NIST AI RMF**.

This project demonstrates how to:
- Catch sensitive data before it leaves an organization (including **UAE-specific formats**: Emirates IDs, `+971` phone numbers, and `AE` IBANs).
- Reduce false positives with checksum/format validators (e.g., **Luhn check** for payment card numbers).
- Replace sensitive items with typed placeholders (`[REDACTED_EMIRATES_ID]`) or masked previews (`t***@falconops.example`).
- Write **privacy-safe audit logs and Markdown reports** that **never store raw sensitive values**.

---

## How It Works

```mermaid
flowchart LR
    A["User Prompt / Document"] --> B["AI DLP Guardrail"]
    B --> C["Detectors + Validators"]
    C --> D["Redaction Engine"]
    C --> E["Privacy-Safe Audit Log (JSON)"]
    D --> F["Safe Redacted Prompt → AI Tool"]
    E --> G["Compliance Report (Markdown)"]
```

---

## What It Detects

| Rule ID | Category | Finding | Severity | Reference |
| :--- | :--- | :--- | :--- | :--- |
| `PII-UAE-001` | UAE Identity | Emirates ID (`784-YYYY-NNNNNNN-C`) | Critical | OWASP LLM02 |
| `FIN-001` | Financial | Payment Card Number (Luhn-validated) | Critical | OWASP LLM02 |
| `FIN-UAE-002` | Financial | UAE IBAN (`AE` + 21 digits) | High | OWASP LLM02 |
| `SEC-001` | Credentials | API Key / Secret / Password assignment | Critical | OWASP LLM02 |
| `SEC-002` | Credentials | Bearer / `sk-` token strings | Critical | OWASP LLM02 |
| `SEC-003` | Credentials | Private key headers | Critical | OWASP LLM02 |
| `PII-002` | Personal Data | Passport number reference | High | OWASP LLM02 |
| `PII-UAE-002` | Personal Data | UAE phone number (`+971` / `05x`) | Medium | OWASP LLM02 |
| `PII-001` | Personal Data | Email address | Medium | OWASP LLM02 |
| `GOV-001` | Classification | Confidential / Internal / Restricted markings | Medium | NIST AI RMF |
| `NET-001` | Network | Internal IPv4 address (`10.x`, `172.16–31.x`, `192.168.x`) | Low | OWASP LLM02 |

---

## Quick Start

### 1. Interactive Web Demo (No Setup)
Open `web/index.html` directly in any browser (or enable **GitHub Pages** on this repository). Everything runs locally in the browser — no text leaves your device.

### 2. Python CLI (Python 3.10+, Standard Library Only)
No `pip install` needed.

```bash
# Scan a sample file and export both a privacy-safe audit log and Markdown report
python cli.py -f samples/aviation_ops_note.txt --log audit_log.json --report report.md

# Scan inline text using masked previews instead of typed placeholders
python cli.py -t "Contact 050 555 0192 or user@example.com" --mode mask

# List all active detection rules
python cli.py --list-rules
```

### 3. Run Unit Tests
```bash
python -m unittest discover -s tests -v
```

---

## Project Structure

```text
ai-dlp-guardrail/
├── cli.py                        # Command-line interface
├── guardrail/
│   ├── detectors.py              # Regex + Luhn/IBAN validation rules
│   ├── redactor.py               # Redaction engine + 0-100 risk scoring
│   └── audit.py                  # Privacy-safe JSON audit log & Markdown report writer
├── samples/                      # 100% fictional test notes (aviation, HR, dev config)
├── tests/
│   └── test_guardrail.py         # Unit tests
└── web/
    └── index.html                # Self-contained dark-mode browser demo
```

---

## Limitations & Disclaimer
- Pattern-based DLP catches structured sensitive data well, but **does not replace** enterprise DLP, context-aware NLP/NER models (e.g., for unstructured names or free-text secrets), or organizational policies.
- All sample files and demo values in this repository are **100% fictional and synthetic**. No real personal, corporate, or client data is included.

---

## Author
**Osama Nahlawi** — Information Systems Security Graduate (University of Dubai, 2026) · Dubai, UAE  
LinkedIn: [linkedin.com/in/osamanahlawi](https://www.linkedin.com/in/osamanahlawi/)
